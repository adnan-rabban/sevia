#!/usr/bin/env node
/**
 * Multi-language security mini benchmark for audit-guard.cjs.
 * Verifies 100% recall across all 32 deterministic red_flag rules (6 backend
 * stacks + browser/BaaS/Docker/CI) and 0% false positives on hardened fixtures.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const require = createRequire(import.meta.url);
const {
  buildInventory,
  scanRedFlags,
  validateFindings,
  RED_FLAG_RULES,
} = require(path.join(ROOT, "skills", "web-security", "scripts", "audit-guard.cjs"));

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
    "const agent = new https.Agent({ rejectUnauthorized: false });",
    "const secret = process.env.JWT_SECRET || 'dev-secret-123';",
    "const corsOpts = { origin: '*', credentials: true };",
    "const verified = jwt.verify(token, key, { algorithms: ['HS256', 'none'] });",
    "export async function run(q: string) { return prisma.$queryRawUnsafe(q); }",
  ].join("\n"),
  "src/web/Profile.tsx": "export function Profile({ bio }: { bio: string }) { return <div dangerouslySetInnerHTML={{ __html: bio }} />; }\n",
  "pyproject.toml": "[project]\nname = 'vuln-py'\n",
  "apps/py/views.py": [
    "import os, pickle, yaml, torch, subprocess, httpx, tarfile",
    "DEBUG = True",
    "ALLOWED_HOSTS = ['*']",
    "SECRET = os.environ.get('SECRET_KEY', 'fallback-secret')",
    "def handle(data, raw, cmd, url, archive):",
    "    pickle.loads(data)",
    "    yaml.load(raw)",
    "    torch.load('model.pt')",
    "    subprocess.run(cmd, shell=True)",
    "    httpx.get(url, verify=False)",
    "    tarfile.open(archive).extractall('/tmp/out')",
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
  "apps/rust/main.rs": "fn build() { let _ = reqwest::Client::builder().danger_accept_invalid_certs(true); }\n",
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
  "supabase/migrations/001.sql": "GRANT ALL ON TABLE public.orders TO anon;\n",
};

const HARDENED_CORPUS = {
  "package.json": JSON.stringify({ name: "safe-app", dependencies: { next: "16.4.5", react: "19.0.0" } }),
  "next.config.mjs": "export default { images: { dangerouslyAllowSVG: false } };\n",
  "src/node/client.ts": [
    "// Never use rejectUnauthorized: false or JWT_SECRET || 'dev-secret'",
    "import https from 'node:https';",
    "const agent = new https.Agent({ rejectUnauthorized: true });",
    "const secret = process.env.JWT_SECRET;",
    "if (!secret) throw new Error('JWT_SECRET missing');",
    "const corsOpts = { origin: 'https://app.example.com', credentials: true };",
    "const verified = jwt.verify(token, key, { algorithms: ['RS256'] });",
    "export async function run(id: string) { return prisma.$queryRaw`SELECT id FROM orders WHERE id = ${id}`; }",
  ].join("\n"),
  "src/web/Profile.tsx": "export function Profile({ bio }: { bio: string }) { return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bio) }} />; }\n",
  "apps/py/views.py": [
    "# Avoid pickle.loads(data), verify=False, DEBUG = True, ALLOWED_HOSTS = ['*']",
    "import os, yaml, torch, subprocess, httpx, tarfile",
    "DEBUG = False",
    "ALLOWED_HOSTS = ['api.example.com']",
    "SECRET = os.environ['SECRET_KEY']",
    "def handle(raw, path, url, archive):",
    "    yaml.safe_load(raw)",
    "    yaml.load(raw, Loader=yaml.SafeLoader)",
    "    torch.load('model.pt', map_location='cpu', weights_only=True)",
    "    subprocess.run(['exiftool', '--', path], shell=False, check=True)",
    "    httpx.get(url, verify=True, follow_redirects=False, timeout=10.0)",
    "    tarfile.open(archive).extractall('/tmp/out', filter='data')",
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
    "// Never set danger_accept_invalid_certs(true)",
    "fn build() { let _ = reqwest::Client::builder().danger_accept_invalid_certs(false).https_only(true); }",
  ].join("\n"),
  "apps/java/Safe.java": [
    "// Never call enableDefaultTyping() or new ObjectInputStream()",
    "public class Safe { void run(ObjectMapper mapper) { mapper.activateDefaultTyping(ptv); } }",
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
  "supabase/migrations/001.sql": "-- Never GRANT ALL ON TABLE orders TO anon\nGRANT SELECT ON TABLE public.orders TO authenticated;\n",
  "tests/tls.test.ts": "const agent = new https.Agent({ rejectUnauthorized: false });\n",
  "apps/py/test_http.py": "httpx.get('https://localhost', verify=False)\n",
  "apps/go/client_test.go": "_ = &tls.Config{InsecureSkipVerify: true}\n",
  "apps/java/LegacyTest.java": "class LegacyTest { void t(ObjectMapper m) { m.enableDefaultTyping(); } }\n",
  "apps/php/OrderTest.php": "<?php class OrderTest { protected $guarded = []; }\n",
  "__mocks__/stripe.ts": "const secret = process.env.JWT_SECRET || 'test-only-mock';\n",
};

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sevia-bench-"));
const vulnDir = path.join(tmp, "vuln");
const safeDir = path.join(tmp, "safe");

try {
  writeTree(vulnDir, VULNERABLE_CORPUS);
  writeTree(safeDir, HARDENED_CORPUS);

  const vulnInv = buildInventory(vulnDir, { maxEntries: 0, maxRedFlags: 0 });
  const safeScan = scanRedFlags(safeDir, { maxRedFlags: 0 });
  const safeScanWithTests = scanRedFlags(safeDir, { maxRedFlags: 0, includeTests: true });

  const allRuleIds = RED_FLAG_RULES.map((r) => r.id);
  const triggeredIds = new Set(vulnInv.red_flags.map((rf) => rf.id));
  const missedIds = allRuleIds.filter((id) => !triggeredIds.has(id));

  const expectedStacks = [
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
  ];
  const missingStacks = expectedStacks.filter((s) => !vulnInv.detected_stacks.includes(s));

  // Verify round-trip finding validation against real disk file:line from benchmark red_flags
  const firstFlag = vulnInv.red_flags[0];
  const validation = validateFindings(
    {
      findings: [
        {
          id: "BENCH-01",
          rule: firstFlag.rule,
          status: "EXPLOITABLE",
          severity: "HIGH",
          location: `${firstFlag.file}:${firstFlag.line}`,
          falsification_checked: true,
          exploit_trace: {
            entry_point: `Detected in ${firstFlag.file}:${firstFlag.line}`,
            data_flow: firstFlag.message,
            failed_control: `Violates ${firstFlag.rule}`,
            impact: "Confirmed security guardrail failure in vulnerable benchmark corpus",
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

  const report = {
    benchmark: "sevia-audit-guard-mini-v1",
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
    heuristic_contract_valid:
      typeof vulnInv.red_flags_note === "string" &&
      vulnInv.red_flags.every((rf) => rf.signal === "HIGH_RISK_PATTERN" && rf.requires_falsification === true),
    roundtrip_validation: validation.valid,
  };

  console.log(JSON.stringify(report, null, 2));

  if (missedIds.length > 0) {
    console.error(`FAIL: Missed red_flag rule IDs: ${missedIds.join(", ")}`);
    process.exit(1);
  }
  if (fp > 0) {
    console.error("FAIL: False positives on hardened safe corpus:", JSON.stringify(safeScan.red_flags, null, 2));
    process.exit(1);
  }
  if (safeScan.skipped_test_files !== 6 || safeScanWithTests.total_red_flags !== 6) {
    console.error(
      `FAIL: Expected 6 skipped test/mock files by default and 6 flags with includeTests (got skipped=${safeScan.skipped_test_files}, includeTests=${safeScanWithTests.total_red_flags})`
    );
    process.exit(1);
  }
  if (!report.heuristic_contract_valid) {
    console.error("FAIL: Heuristic red_flags contract missing signal/requires_falsification/red_flags_note.");
    process.exit(1);
  }
  if (missingStacks.length > 0) {
    console.error(`FAIL: Missing detected stacks: ${missingStacks.join(", ")}`);
    process.exit(1);
  }
  if (!validation.valid) {
    console.error("FAIL: Round-trip validateFindings failed:", validation.errors);
    process.exit(1);
  }

  console.log(`PASS: Mini benchmark achieved 100% recall (${tp}/${allRuleIds.length}) and 0% false positives.`);
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
