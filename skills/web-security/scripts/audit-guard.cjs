/**
 * audit-guard.cjs (sevia v1.0.0)
 * Zero-dependency attack-surface inventory and evidence-based findings validator.
 *
 * Usage:
 *   node audit-guard.cjs inventory [targetDir] [--max-entries <N>]
 *   node audit-guard.cjs validate <findings.json> [--root <dir>]
 *   node audit-guard.cjs self-test
 */

'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  '.next',
  '.nuxt',
  '.svelte-kit',
  'dist',
  'build',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  'vendor',
  'target',
]);

const MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MB guard for minified/dump files

const CODE_EXTS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.vue',
  '.svelte',
  '.py',
  '.go',
  '.php',
  '.rs',
  '.java',
  '.sql',
  '.rules',
]);

const GITHUB_WORKFLOW_RE = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;

const ENTRY_POINT_PATTERNS = [
  { type: 'nextjs_server_action', regex: /['"]use server['"]/ },
  { type: 'nextjs_use_cache', regex: /['"]use cache['"]/ },
  {
    type: 'http_route_handler',
    regex: /(?:\bexport\s+async\s+function\s+(?:GET|POST|PUT|PATCH|DELETE)\b|\bexport\s+default\s+(?:async\s+)?function\s+handler\b|\b(?:app|router|fastify)\.(?:get|post|put|patch|delete)\s*\(|@(?:app|router|bp)\.(?:get|post|put|patch|delete|route)\s*\(|@(?:Controller|RestController|Get|Post|Put|Patch|Delete|(?:Get|Post|Put|Patch|Delete|Request)Mapping)\b|#\[(?:get|post|put|patch|delete)\s*\(|\.(?:route|Get|Post|Put|Patch|Delete|Handle|HandleFunc)\s*\(|\bRoute::(?:get|post|put|patch|delete|apiResource|resource)\s*\(|\bhttp\.HandleFunc\s*\(|\.(?:GET|POST|PUT|PATCH|DELETE)\s*\(|\bpath\s*\(\s*['"])/,
  },
  {
    type: 'webhook_or_payment',
    regex: /\b(?:webhook|stripe|midtrans|xendit|constructEvent|timingSafeEqual|compare_digest|ConstantTimeCompare|hash_equals)\b/i,
  },
  {
    type: 'concurrency_or_payment',
    regex: /\b(?:lockForUpdate|FOR\s+UPDATE|Idempotency-Key|idempotencyKey)\b/i,
  },
  {
    type: 'auth_or_session',
    regex: /(?:\b(?:getSession|getUser|verifyIdToken|jwt\.(?:verify|decode|sign)|Authorization|express-session|next-auth|getServerSession|clerkMiddleware)\b|\bAuth::|\bDepends\s*\()/,
  },
  {
    type: 'database_migration_or_rls',
    regex: /\b(?:CREATE\s+TABLE|ROW\s+LEVEL\s+SECURITY|SECURITY\s+DEFINER|GRANT\s+ALL)\b/i,
  },
  {
    type: 'firebase_rules',
    regex: /(?:\ballow\s+(?:read|write|get|list|create|update|delete)(?:\s*,\s*(?:read|write|get|list|create|update|delete))*\s*:|\brequest\.auth\b)/,
  },
  {
    type: 'ai_or_mcp_tool',
    regex: /(?:\b(?:McpServer|FastMCP|StreamableHTTPServerTransport|OpenAI|Anthropic|GoogleGenerativeAI|GoogleGenAI|generateText|streamText|langchain|llamaindex)\b|@mcp\.tool\b)/,
  },
  {
    type: 'file_upload_or_ssrf',
    regex: /\b(?:multer|formidable|busboy|UploadFile|FormFile|undici|axios\.|httpx\.|requests\.(?:get|post|request)|urllib\.request|aiohttp|http\.Get|file_get_contents|curl_exec)\b|\b(?:sharp|fetch|got|ky)\s*\(/,
  },
  {
    type: 'injection_or_deserialization_sink',
    regex: /(?:\b(?:execSync|child_process|subprocess\.|os\.system|DB::raw|executeRawUnsafe|dangerouslySetInnerHTML|v-html|innerHTML)\b|\$queryRawUnsafe\b|\b(?:pickle\.loads|yaml\.load|unserialize)\s*\(|\{@html\b|\baddEventListener\s*\(\s*['"]message['"])/,
  },
];

function toPosixPath(p) {
  return p.split(path.sep).join('/');
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function walkFiles(dir, results = []) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return results;
  }
  for (const entry of entries) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(fullPath, results);
    } else if (entry.isFile()) {
      results.push(fullPath);
    }
  }
  return results;
}

function safeReadText(filePath) {
  try {
    const stat = fs.statSync(filePath);
    if (stat.size > MAX_FILE_BYTES) return null;
    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
}

function detectStacks(files, fileCache) {
  const stacks = new Set();
  const baseNames = new Set(files.map((f) => path.basename(f)));
  const posixPaths = files.map((f) => toPosixPath(f));

  const packageJsonFiles = files.filter((f) => path.basename(f) === 'package.json');
  if (packageJsonFiles.length > 0) {
    stacks.add('node');
    for (const pkgPath of packageJsonFiles) {
      const raw = fileCache.get(pkgPath) ?? safeReadText(pkgPath);
      if (raw !== null) fileCache.set(pkgPath, raw);
      if (!raw) continue;
      try {
        const pkg = JSON.parse(raw);
        const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        if (allDeps.next) stacks.add('nextjs');
        if (Object.keys(allDeps).some((k) => k.startsWith('@supabase/'))) stacks.add('supabase');
        if (allDeps.firebase || allDeps['firebase-admin']) stacks.add('firebase');
        if (allDeps.react || allDeps.vue || allDeps.svelte) stacks.add('frontend_web');
        if (allDeps.stripe || allDeps['midtrans-client'] || allDeps['xendit-node']) stacks.add('payments');
      } catch {
        // Ignore malformed package.json during static scan
      }
    }
  }

  if ([...baseNames].some((n) => n.startsWith('next.config.'))) {
    stacks.add('nextjs');
  }
  if (files.some((f) => f.endsWith('.vue') || f.endsWith('.svelte'))) {
    stacks.add('frontend_web');
  }

  if (posixPaths.some((f) => f.includes('/supabase/') || f.endsWith('.sql'))) {
    const hasSupabaseHints = files.some((f) => {
      if (!f.endsWith('.sql')) return false;
      const txt = fileCache.get(f) ?? safeReadText(f);
      if (txt !== null) fileCache.set(f, txt);
      return txt ? /auth\.uid\(\)|ROW\s+LEVEL\s+SECURITY|anon|authenticated/i.test(txt) : false;
    });
    if (hasSupabaseHints) stacks.add('supabase');
  }

  if (baseNames.has('firebase.json') || baseNames.has('firestore.rules') || baseNames.has('storage.rules')) {
    stacks.add('firebase');
  }
  if (baseNames.has('pyproject.toml') || baseNames.has('requirements.txt') || files.some((f) => f.endsWith('.py'))) {
    stacks.add('python');
  }
  if (baseNames.has('go.mod') || files.some((f) => f.endsWith('.go'))) {
    stacks.add('go');
  }
  if (baseNames.has('composer.json') || files.some((f) => f.endsWith('.php'))) {
    stacks.add('php');
  }
  if (baseNames.has('Cargo.toml') || files.some((f) => f.endsWith('.rs'))) {
    stacks.add('rust');
  }
  if (
    baseNames.has('pom.xml') ||
    baseNames.has('build.gradle') ||
    baseNames.has('build.gradle.kts') ||
    files.some((f) => f.endsWith('.java'))
  ) {
    stacks.add('java');
  }
  if ([...baseNames].some((n) => n.startsWith('Dockerfile') || n.endsWith('.Dockerfile') || n.startsWith('docker-compose'))) {
    stacks.add('docker');
  }
  if (posixPaths.some((f) => GITHUB_WORKFLOW_RE.test(f))) {
    stacks.add('github_actions');
  }

  return [...stacks].sort();
}

function isManifestOrInfra(base, posixRelPath) {
  if (
    base === 'package.json' ||
    base === 'pyproject.toml' ||
    base === 'go.mod' ||
    base === 'composer.json' ||
    base === 'Cargo.toml' ||
    base === 'pom.xml' ||
    (base.startsWith('requirements') && base.endsWith('.txt')) ||
    base.startsWith('build.gradle') ||
    base.startsWith('next.config.') ||
    base.startsWith('Dockerfile') ||
    base.endsWith('.Dockerfile') ||
    base.startsWith('docker-compose') ||
    base === 'firebase.json' ||
    base.startsWith('.env')
  ) {
    return true;
  }
  if (GITHUB_WORKFLOW_RE.test(posixRelPath)) {
    return true;
  }
  return false;
}

function buildInventory(targetDir = '.', options = {}) {
  const maxEntries = Number.isInteger(options.maxEntries) && options.maxEntries >= 0 ? options.maxEntries : 200;
  const resolvedRoot = path.resolve(targetDir || '.');
  const allFiles = walkFiles(resolvedRoot);
  const fileCache = new Map();
  const stacks = detectStacks(allFiles, fileCache);
  const entryPoints = [];

  for (const filePath of allFiles) {
    const ext = path.extname(filePath);
    const base = path.basename(filePath);
    const relPath = path.relative(resolvedRoot, filePath);
    const posixRel = toPosixPath(relPath);

    if (isManifestOrInfra(base, posixRel)) {
      const cat = GITHUB_WORKFLOW_RE.test(posixRel) ? 'ci_workflow' : 'infra_or_manifest';
      entryPoints.push({ file: posixRel, line: 1, categories: [cat] });
      if (!CODE_EXTS.has(ext)) continue;
    }

    if (!CODE_EXTS.has(ext)) continue;

    const content = fileCache.get(filePath) ?? safeReadText(filePath);
    if (!content) continue;

    const lines = content.split(/\r?\n/);
    lines.forEach((lineText, idx) => {
      const matched = [];
      for (const pat of ENTRY_POINT_PATTERNS) {
        if (pat.regex.test(lineText)) {
          matched.push(pat.type);
        }
      }
      if (matched.length > 0) {
        entryPoints.push({
          file: posixRel,
          line: idx + 1,
          categories: matched,
        });
      }
    });
  }

  const summaryByCategory = {};
  for (const ep of entryPoints) {
    for (const cat of ep.categories) {
      summaryByCategory[cat] = (summaryByCategory[cat] || 0) + 1;
    }
  }
  const truncated = maxEntries > 0 && entryPoints.length > maxEntries;
  const returned = truncated ? entryPoints.slice(0, maxEntries) : entryPoints;

  return {
    target: resolvedRoot,
    detected_stacks: stacks,
    conditional_pack_active: stacks.some((s) => ['nextjs', 'supabase', 'firebase'].includes(s)),
    payment_pack_active: stacks.includes('payments'),
    web_pack_active: stacks.includes('frontend_web'),
    total_files_scanned: allFiles.length,
    total_entry_points: entryPoints.length,
    returned_entry_points: returned.length,
    truncated,
    summary_by_category: summaryByCategory,
    entry_points: returned,
  };
}

const RULE_LIMITS = { SEC: 37, WEB: 7, MOB: 16, DSK: 16 };

function isValidSecRule(rule) {
  if (typeof rule !== 'string') return false;
  const match = /^(SEC|WEB|MOB|DSK)-(\d{2})$/.exec(rule);
  if (!match) return false;
  const max = RULE_LIMITS[match[1]];
  const num = Number(match[2]);
  return num >= 1 && num <= max;
}

function verifyLocationOnDisk(rootDir, location, lineCountCache) {
  const trimmed = location.trim();
  const match = /^(.+?):(\d+)(?::(\d+))?$/.exec(trimmed);
  if (!match) {
    const sep = trimmed.lastIndexOf(':');
    if (sep <= 0) {
      return `location "${location}" must be in "file:line" format when --root is set.`;
    }
    return `location "${location}" has invalid line number "${trimmed.slice(sep + 1).trim()}".`;
  }
  const relFile = match[1].trim();
  const lineNum = Number(match[2]);
  const colNum = match[3] !== undefined ? Number(match[3]) : null;
  if (!relFile) {
    return `location "${location}" must be in "file:line" format when --root is set.`;
  }
  if (!Number.isInteger(lineNum) || lineNum < 1 || (colNum !== null && (!Number.isInteger(colNum) || colNum < 1))) {
    return `location "${location}" has invalid line number "${match[2]}".`;
  }
  let realRoot;
  try {
    realRoot = fs.realpathSync(path.resolve(rootDir));
  } catch {
    return `invalid --root directory "${rootDir}".`;
  }
  const rootPrefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
  const fullPath = path.resolve(realRoot, relFile);
  if (fullPath !== realRoot && !fullPath.startsWith(rootPrefix)) {
    return `location "${location}" escapes --root directory.`;
  }
  if (!fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
    return `location "${location}" references a file that does not exist under --root.`;
  }
  let realTarget;
  try {
    realTarget = fs.realpathSync(fullPath);
  } catch {
    return `location "${location}" could not be resolved under --root.`;
  }
  if (realTarget !== realRoot && !realTarget.startsWith(rootPrefix)) {
    return `location "${location}" resolves via symlink outside --root directory.`;
  }
  let totalLines = lineCountCache.get(realTarget);
  if (totalLines === undefined) {
    const content = safeReadText(realTarget);
    if (content === null) {
      return `location "${location}" could not be read under --root.`;
    }
    totalLines = content.split(/\r?\n/).length;
    lineCountCache.set(realTarget, totalLines);
  }
  if (lineNum > totalLines) {
    return `location "${location}" line ${lineNum} exceeds file length (${totalLines} lines).`;
  }
  return null;
}

function validateFindings(payload, options = {}) {
  const errors = [];
  const rootDir = options.rootDir ? path.resolve(options.rootDir) : null;
  const lineCountCache = new Map();
  if (!payload || typeof payload !== 'object' || !Array.isArray(payload.findings)) {
    return { valid: false, errors: ['Root JSON must be an object containing a "findings" array.'] };
  }

  const allowedStatuses = new Set(['EXPLOITABLE', 'UNVERIFIED', 'HARDENING']);
  const exploitableSeverities = new Set(['CRITICAL', 'HIGH', 'MEDIUM']);
  const nonExploitableSeverities = new Set(['LOW', 'INFO', null, undefined]);
  const seenIds = new Set();

  payload.findings.forEach((item, index) => {
    const prefix = `findings[${index}] (${item && isNonEmptyString(item.id) ? item.id : 'no-id'})`;

    if (!item || typeof item !== 'object') {
      errors.push(`${prefix}: finding must be an object.`);
      return;
    }
    if (!isNonEmptyString(item.id)) {
      errors.push(`${prefix}: missing non-empty "id".`);
    } else if (seenIds.has(item.id)) {
      errors.push(`${prefix}: duplicate finding "id" "${item.id}".`);
    } else {
      seenIds.add(item.id);
    }

    if (!isValidSecRule(item.rule)) {
      errors.push(`${prefix}: missing or invalid "rule" (expected SEC-01..37, WEB-01..07, MOB-01..16, or DSK-01..16).`);
    }
    if (!isNonEmptyString(item.location)) {
      errors.push(`${prefix}: missing "location" (expected "file:line").`);
    } else if (rootDir) {
      const locErr = verifyLocationOnDisk(rootDir, item.location, lineCountCache);
      if (locErr) errors.push(`${prefix}: ${locErr}`);
    }
    if (!allowedStatuses.has(item.status)) {
      errors.push(`${prefix}: invalid "status" "${item.status}" (must be EXPLOITABLE, UNVERIFIED, or HARDENING).`);
      return;
    }

    if (item.status === 'EXPLOITABLE') {
      if (!exploitableSeverities.has(item.severity)) {
        errors.push(`${prefix}: EXPLOITABLE finding must have severity CRITICAL, HIGH, or MEDIUM.`);
      }
      const trace = item.exploit_trace;
      if (
        !trace ||
        typeof trace !== 'object' ||
        !isNonEmptyString(trace.entry_point) ||
        !isNonEmptyString(trace.data_flow) ||
        !isNonEmptyString(trace.failed_control) ||
        !isNonEmptyString(trace.impact)
      ) {
        errors.push(
          `${prefix}: EXPLOITABLE finding requires non-empty 4-link "exploit_trace" strings (entry_point, data_flow, failed_control, impact).`
        );
      }
      if (item.falsification_checked !== true) {
        errors.push(`${prefix}: EXPLOITABLE finding must set "falsification_checked": true.`);
      }
    }

    if (item.status === 'UNVERIFIED') {
      if (item.severity !== null && item.severity !== undefined) {
        errors.push(`${prefix}: UNVERIFIED finding MUST NOT have a severity score (found "${item.severity}").`);
      }
      if (!isNonEmptyString(item.verification_needed)) {
        errors.push(`${prefix}: UNVERIFIED finding must specify non-empty "verification_needed".`);
      }
    }

    if (item.status === 'HARDENING') {
      if (!nonExploitableSeverities.has(item.severity)) {
        errors.push(`${prefix}: HARDENING note cannot have CRITICAL/HIGH/MEDIUM severity (found "${item.severity}").`);
      }
    }
  });

  return {
    valid: errors.length === 0,
    total_findings: payload.findings.length,
    errors,
  };
}

function runSelfTest() {
  const assertions = [];
  const assert = (cond, msg) => {
    if (!cond) {
      console.error(`Self-test failed: ${msg}`);
      process.exit(1);
    }
    assertions.push(msg);
  };

  const validCase = validateFindings({
    findings: [
      {
        id: 'F-01',
        rule: 'SEC-03',
        status: 'EXPLOITABLE',
        severity: 'HIGH',
        location: 'src/api/orders.ts:42',
        exploit_trace: {
          entry_point: 'GET /api/orders/:id query param id',
          data_flow: 'req.params.id passed directly into db.orders.findUnique',
          failed_control: 'No user_id or tenant_id predicate in query or RLS',
          impact: 'Any authenticated user can read arbitrary customer orders',
        },
        falsification_checked: true,
      },
      {
        id: 'F-02',
        rule: 'SEC-12',
        status: 'UNVERIFIED',
        severity: null,
        location: 'Dockerfile:1',
        verification_needed: 'Verify live container node -v against baselines.json ecosystems.node.runtime_baselines.22_lts',
      },
      {
        id: 'F-03',
        rule: 'SEC-28',
        status: 'HARDENING',
        severity: 'LOW',
        location: 'next.config.ts:10',
      },
    ],
  });
  assert(validCase.valid, 'validCase passes');

  assert(
    !validateFindings({
      findings: [{ id: 'BAD-01', rule: 'SEC-35', status: 'UNVERIFIED', severity: 'CRITICAL', location: 'a.sql:1' }],
    }).valid,
    'rejects UNVERIFIED with CRITICAL severity'
  );

  assert(
    !validateFindings({
      findings: [{ id: 'BAD-02', rule: 'SEC-01', status: 'EXPLOITABLE', severity: 'HIGH', location: 'db.py:19', falsification_checked: false }],
    }).valid,
    'rejects EXPLOITABLE without 4-link trace & falsification'
  );

  assert(
    !validateFindings({
      findings: [
        {
          id: 'BAD-03',
          rule: 'SEC-03',
          status: 'EXPLOITABLE',
          severity: 'HIGH',
          location: 'a.ts:1',
          exploit_trace: { entry_point: '   ', data_flow: 'x', failed_control: 'y', impact: 'z' },
          falsification_checked: true,
        },
      ],
    }).valid,
    'rejects whitespace-only exploit_trace field'
  );

  assert(
    !validateFindings({
      findings: [{ id: 'BAD-04', rule: 'SEC-38', status: 'HARDENING', severity: 'LOW', location: 'app.ts:1' }],
    }).valid,
    'rejects out-of-range rule SEC-38'
  );

  assert(
    !validateFindings({
      findings: [
        { id: 'DUP-1', rule: 'SEC-28', status: 'HARDENING', severity: 'LOW', location: 'a.ts:1' },
        { id: 'DUP-1', rule: 'SEC-28', status: 'HARDENING', severity: 'LOW', location: 'b.ts:1' },
      ],
    }).valid,
    'rejects duplicate finding id'
  );

  // Multi-language, monorepo, CI, Firebase, Vue, Svelte, NestJS, Go, PHP inventory test
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-guard-test-'));
  let inv;
  try {
    const fixtures = {
      '.github/workflows/deploy.yml': 'on: pull_request_target\njobs: {}\n',
      'apps/web/next.config.mjs': 'export default { images: { dangerouslyAllowSVG: true } };\n',
      'apps/nest/users.controller.ts': '@Controller("users")\n@Post()\nasync create() { return prisma.$queryRawUnsafe(q); }\n',
      'apps/go/main.go': 'r.POST("/orders", handler)\n',
      'apps/gochi/main.go': 'r := chi.NewRouter()\nr.Get("/orders/{id}", getOrder)\nr.Post("/orders", createOrder)\n',
      'apps/java/UserController.java': '@RestController\npublic class UserController {\n  @GetMapping("/users/{id}") public User get() { return null; }\n}\n',
      'apps/rust/main.rs': '#[get("/orders/{id}")]\nasync fn get_order() {}\nfn app() { Router::new().route("/pay", post(pay)); }\n',
      'apps/api/main.py': '@app.post("/pay")\ndef pay():\n    yaml.load("raw")\n',
      'apps/php/routes.php': 'Route::post("/charge", fn() => unserialize($x));\n',
      'apps/svelte/Page.svelte': '<div>{@html userHtml}</div>\n',
      'apps/vue/App.vue': '<div v-html="raw"></div>\n',
      'firestore.rules': 'match /users/{uid} { allow read, write: if true; }\n',
    };
    for (const [rel, content] of Object.entries(fixtures)) {
      const full = path.join(tmpDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
    }
    inv = buildInventory(tmpDir);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const hasEntry = (file, cat) => inv.entry_points.some((e) => e.file === file && e.categories.includes(cat));
  assert(inv.detected_stacks.includes('nextjs'), 'detects nextjs from next.config.mjs without package.json');
  assert(inv.detected_stacks.includes('frontend_web'), 'detects frontend_web from .vue/.svelte');
  assert(inv.detected_stacks.includes('github_actions'), 'detects github_actions at root');
  assert(hasEntry('.github/workflows/deploy.yml', 'ci_workflow'), 'inventories root .github/workflows/*.yml');
  assert(hasEntry('apps/nest/users.controller.ts', 'http_route_handler'), 'inventories NestJS @Controller/@Post');
  assert(hasEntry('apps/nest/users.controller.ts', 'injection_or_deserialization_sink'), 'inventories prisma.$queryRawUnsafe');
  assert(hasEntry('apps/go/main.go', 'http_route_handler'), 'inventories Go Gin/Echo r.POST("/orders")');
  assert(hasEntry('apps/gochi/main.go', 'http_route_handler'), 'inventories Go chi r.Get/r.Post');
  assert(hasEntry('apps/java/UserController.java', 'http_route_handler'), 'inventories Java Spring @RestController/@GetMapping');
  assert(hasEntry('apps/rust/main.rs', 'http_route_handler'), 'inventories Rust actix #[get] and axum .route()');
  assert(hasEntry('apps/api/main.py', 'injection_or_deserialization_sink'), 'inventories yaml.load("raw")');
  assert(hasEntry('apps/php/routes.php', 'injection_or_deserialization_sink'), 'inventories PHP unserialize($x)');
  assert(hasEntry('apps/svelte/Page.svelte', 'injection_or_deserialization_sink'), 'inventories Svelte {@html}');
  assert(hasEntry('apps/vue/App.vue', 'injection_or_deserialization_sink'), 'inventories Vue v-html');
  assert(hasEntry('firestore.rules', 'firebase_rules'), 'inventories Firestore multi-verb allow read, write:');
  assert(inv.summary_by_category.http_route_handler >= 2, 'computes summary_by_category counts');

  // Truncation cap test + MOB/DSK + --root file:line verification
  const tmpCap = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-guard-cap-'));
  try {
    fs.writeFileSync(path.join(tmpCap, 'a.ts'), 'export async function GET() {}\nexport async function POST() {}\nexport async function DELETE() {}\n');
    const capped = buildInventory(tmpCap, { maxEntries: 1 });
    assert(capped.total_entry_points === 3 && capped.returned_entry_points === 1 && capped.truncated === true, 'caps inventory output with maxEntries');

    assert(
      validateFindings(
        {
          findings: [
            { id: 'W-1', rule: 'WEB-01', status: 'HARDENING', severity: 'LOW', location: 'a.ts:1' },
            { id: 'W-7', rule: 'WEB-07', status: 'HARDENING', severity: 'LOW', location: 'a.ts:2' },
            { id: 'M-1', rule: 'MOB-16', status: 'HARDENING', severity: 'LOW', location: 'a.ts:1' },
            { id: 'D-1', rule: 'DSK-16', status: 'HARDENING', severity: 'LOW', location: 'a.ts:3' },
            { id: 'D-2', rule: 'DSK-01', status: 'HARDENING', severity: 'LOW', location: 'a.ts:2:5' },
          ],
        },
        { rootDir: tmpCap }
      ).valid,
      'accepts WEB-01..07, MOB-01..16, DSK-01..16 and valid --root file:line[:col]'
    );
    assert(
      !validateFindings({ findings: [{ id: 'W-BAD', rule: 'WEB-08', status: 'HARDENING', severity: 'LOW', location: 'a.ts:1' }] }).valid,
      'rejects out-of-range WEB-08'
    );
    assert(
      !validateFindings({ findings: [{ id: 'M-BAD', rule: 'MOB-17', status: 'HARDENING', severity: 'LOW', location: 'a.ts:1' }] }).valid,
      'rejects out-of-range MOB-17'
    );
    assert(
      !validateFindings({ findings: [{ id: 'D-BAD', rule: 'DSK-17', status: 'HARDENING', severity: 'LOW', location: 'a.ts:1' }] }).valid,
      'rejects out-of-range DSK-17'
    );
    assert(
      !validateFindings(
        { findings: [{ id: 'R-BAD1', rule: 'SEC-01', status: 'HARDENING', severity: 'LOW', location: 'nonexistent.ts:99999' }] },
        { rootDir: tmpCap }
      ).valid,
      'rejects nonexistent file under --root'
    );
    assert(
      !validateFindings(
        { findings: [{ id: 'R-BAD2', rule: 'SEC-01', status: 'HARDENING', severity: 'LOW', location: 'a.ts:999' }] },
        { rootDir: tmpCap }
      ).valid,
      'rejects out-of-range line number under --root'
    );
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-guard-out-'));
    try {
      const outsideFile = path.join(outsideDir, 'secret.txt');
      fs.writeFileSync(outsideFile, 'secret\n');
      const linkPath = path.join(tmpCap, 'escape.txt');
      let symlinkCreated = false;
      try {
        fs.symlinkSync(outsideFile, linkPath);
        symlinkCreated = true;
      } catch (err) {
        if (!err || err.code !== 'EPERM') throw err;
      }
      if (symlinkCreated) {
        assert(
          !validateFindings(
            { findings: [{ id: 'R-BAD3', rule: 'SEC-01', status: 'HARDENING', severity: 'LOW', location: 'escape.txt:1' }] },
            { rootDir: tmpCap }
          ).valid,
          'rejects symlink escaping --root via realpath'
        );
      }
    } finally {
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(tmpCap, { recursive: true, force: true });
  }

  console.log(JSON.stringify({ status: 'ok', tests_passed: assertions.length }, null, 2));
}

function printUsage() {
  console.error(
    'Usage:\n  node audit-guard.cjs inventory [targetDir] [--max-entries <N>]\n  node audit-guard.cjs validate <findings.json> [--root <dir>]\n  node audit-guard.cjs self-test'
  );
}

if (require.main === module) {
  const [, , command, ...rest] = process.argv;
  if (command === '--help' || command === '-h') {
    printUsage();
    process.exit(0);
  }
  if (command === 'inventory') {
    let targetDir = '.';
    let maxEntries = 200;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--help' || arg === '-h') {
        printUsage();
        process.exit(0);
      } else if (arg === '--max-entries') {
        const nextVal = rest[++i];
        if (nextVal === undefined || nextVal.startsWith('-')) {
          console.error('Missing value for --max-entries.');
          process.exit(1);
        }
        const parsed = Number(nextVal);
        if (!Number.isInteger(parsed) || parsed < 0) {
          console.error('Invalid --max-entries value (expected non-negative integer).');
          process.exit(1);
        }
        maxEntries = parsed;
      } else if (arg.startsWith('-')) {
        console.error(`Unknown option for inventory: ${arg}`);
        printUsage();
        process.exit(1);
      } else {
        targetDir = arg;
      }
    }
    console.log(JSON.stringify(buildInventory(targetDir, { maxEntries }), null, 2));
  } else if (command === 'validate') {
    let findingsPath = null;
    let rootDir = null;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--help' || arg === '-h') {
        printUsage();
        process.exit(0);
      } else if (arg === '--root') {
        const nextVal = rest[++i];
        if (nextVal === undefined || nextVal.startsWith('-')) {
          console.error('Missing value for --root.');
          process.exit(1);
        }
        rootDir = nextVal;
      } else if (arg.startsWith('-')) {
        console.error(`Unknown option for validate: ${arg}`);
        printUsage();
        process.exit(1);
      } else if (!findingsPath) {
        findingsPath = arg;
      } else {
        console.error(`Unexpected extra argument for validate: ${arg}`);
        printUsage();
        process.exit(1);
      }
    }
    if (!findingsPath) {
      printUsage();
      process.exit(1);
    }
    const targetFile = path.resolve(findingsPath);
    let raw;
    try {
      raw = JSON.parse(fs.readFileSync(targetFile, 'utf8'));
    } catch (err) {
      console.error(JSON.stringify({ valid: false, errors: [`Failed to read/parse JSON: ${err.message}`] }, null, 2));
      process.exit(1);
    }
    const result = validateFindings(raw, { rootDir });
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exit(1);
  } else if (command === 'self-test') {
    runSelfTest();
  } else {
    printUsage();
    process.exit(1);
  }
}

module.exports = { buildInventory, validateFindings, isValidSecRule };
