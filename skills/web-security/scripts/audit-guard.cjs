/**
 * audit-guard.cjs (sevia v1.0.1)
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

const INSTALLED_SKILLS_DIR_RE = /(?:^|\/)\.[^/]+\/skills(?:\/|$)/i;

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
  '.twig',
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
    regex: /(?:\bexport\s+async\s+function\s+(?:GET|POST|PUT|PATCH|DELETE)\b|\bexport\s+default\s+(?:async\s+)?function\s+handler\b|\b(?:app|router|fastify)\.(?:get|post|put|patch|delete)\s*\(|@(?:app|router|bp)\.(?:get|post|put|patch|delete|route)\s*\(|@(?:Controller|RestController|Get|Post|Put|Patch|Delete|(?:Get|Post|Put|Patch|Delete|Request)Mapping)\b|#\[(?:get|post|put|patch|delete|Route)\s*\(|\.(?:route|Get|Post|Put|Patch|Delete|Handle|HandleFunc)\s*\(|\bRoute::(?:get|post|put|patch|delete|apiResource|resource)\s*\(|\bhttp\.HandleFunc\s*\(|\.(?:GET|POST|PUT|PATCH|DELETE)\s*\(|\bpath\s*\(\s*['"])/,
  },
  {
    type: 'webhook_or_payment',
    regex: /\b(?:webhook|stripe|midtrans|xendit|constructEvent|timingSafeEqual|compare_digest|ConstantTimeCompare|hash_equals|ct_eq)\b/i,
  },
  {
    type: 'concurrency_or_payment',
    regex: /\b(?:lockForUpdate|FOR\s+UPDATE|Idempotency-Key|idempotencyKey)\b/i,
  },
  {
    type: 'auth_or_session',
    regex: /(?:\b(?:getSession|getUser|verifyIdToken|verifyAuthenticationResponse|verifyRegistrationResponse|jwt\.(?:verify|decode|sign|Parse|ParseWithClaims)|jsonwebtoken::|Authorization|express-session|next-auth|getServerSession|clerkMiddleware|SecurityFilterChain|authorizeHttpRequests|NewCrossOriginProtection|AddInsecureBypassPattern|set_config)\b|\b(?:Auth|Gate)::|\$this->authorize\s*\(|#\[IsGranted\b|\bDepends\s*\(|@PreAuthorize\b)/,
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
    regex: /(?:\b(?:McpServer|FastMCP|StreamableHTTPServerTransport|OpenAI|Anthropic|GoogleGenerativeAI|GoogleGenAI|generateText|streamText|langchain|llamaindex)\b|@mcp\.tool\b|sampling\/createMessage)/,
  },
  {
    type: 'file_upload_or_ssrf',
    regex: /\b(?:multer|formidable|busboy|UploadFile|FormFile|undici|axios\.|httpx\.|requests\.(?:get|post|request)|urllib\.request|urllib3\.|aiohttp|http\.(?:Get|Post|Head|DefaultClient)|InsecureSkipVerify|file_get_contents|curl_exec|CURLOPT_SSL_VERIFYPEER|reqwest::|danger_accept_invalid_certs|danger_accept_invalid_hostnames|RestTemplate|RestClient|WebClient|X509TrustManager|puppeteer|playwright|WeasyPrint)\b|\bHttp::(?:get|post|put|patch|delete|withOptions|withoutVerifying)\b|['"]verify['"]\s*=>\s*false\b|\b(?:sharp|fetch|got|ky)\s*\(|\bverify\s*=\s*False\b|text\/event-stream/,
  },
  {
    type: 'injection_or_deserialization_sink',
    regex: /(?:\b(?:execSync|child_process|subprocess\.|os\.system|DB::raw|executeRawUnsafe|dangerouslySetInnerHTML|v-html|innerHTML|sqlx::raw_sql|Command::new|ObjectInputStream|SpelExpressionParser|enableDefaultTyping|InitialContext|DocumentBuilderFactory|tarfile\.open)\b|\bexec\.Command(?:Context)?\b|\bvm\.runIn(?:New|This)?Context\s*\(|text\/template|\btemplate\.(?:HTML|JS|URL)\s*\(|\b(?:db|tx)\.Raw\s*\(|\b(?:whereRaw|orderByRaw|selectRaw|havingRaw|createTemplate|shell_exec|passthru|proc_open|popen|eval)\s*\(|\bProcess::fromShellCommandline\s*\(|\{!!|\{\{[^}]*\|\s*raw\b|\$guarded\s*=\s*\[\s*\]|\bJpaSort\.unsafe\b|\bRuntime\.getRuntime\(\)\.exec\b|\$queryRawUnsafe\b|\bunsafe\s*\{|\b(?:pickle\.loads|yaml\.load|unserialize|torch\.load|mark_safe|RawSQL|jinja2\.Template|Markup)\s*\(|\.\s*extractall\s*\(|\{@html\b|\baddEventListener\s*\(\s*['"]message['"])/,
  },
];

const JS_TS_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']);
const ENV_TEMPLATE_RE = /\.(?:example|sample|template|dist)$/i;
const DOCKER_COMPOSE_RE = /^docker-compose.*\.ya?ml$|^compose.*\.ya?ml$/i;
const DOCKERFILE_RE = /^Dockerfile(?:\..+)?$|\.Dockerfile$/i;
const REQUIREMENTS_RE = /^requirements.*\.txt$/i;
const TEST_DIR_RE = /(?:^|\/)(?:test|tests|__tests__|__mocks__|fixtures?|mocks?|spec|specs|e2e)(?:\/|$)/i;
const TEST_FILE_RE = /(?:\.(?:test|spec|e2e)\.[^.]+$|_test\.go$|^(?:test_.*|.*_test)\.py$|(?:Test|Tests|IT)\.(?:java|php)$)/;
const RED_FLAGS_NOTE =
  'Heuristic single-line pattern leads only (test/fixture files skipped unless --include-tests is set). Verify surrounding context and falsify in Pass 2 before reporting as EXPLOITABLE; not a replacement for AST/taint SAST.';

const RED_FLAG_RULES = [
  {
    id: 'tls_reject_unauthorized_false',
    rule: 'SEC-08',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => JS_TS_EXTS.has(ext) || (base.startsWith('.env') && !ENV_TEMPLATE_RE.test(base)),
    regex: /\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0\b/,
    message: 'TLS certificate verification disabled in Node.js',
  },
  {
    id: 'tls_python_verify_false',
    rule: 'SEC-08',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.py',
    regex: /\bverify\s*=\s*False\b/,
    message: 'TLS certificate verification disabled (verify=False)',
  },
  {
    id: 'tls_go_insecure_skip_verify',
    rule: 'SEC-08',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.go',
    regex: /\bInsecureSkipVerify\s*:\s*true\b/,
    message: 'TLS certificate verification disabled (InsecureSkipVerify: true)',
  },
  {
    id: 'tls_rust_danger_accept_invalid',
    rule: 'SEC-08',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)/,
    message: 'TLS certificate/hostname verification disabled in Rust HTTP client',
  },
  {
    id: 'tls_php_verify_disabled',
    rule: 'SEC-08',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.php',
    regex: /\bHttp::withoutVerifying\s*\(|\bCURLOPT_SSL_VERIFYPEER\s*(?:=>|,)\s*(?:false|0)\b|['"]verify['"]\s*=>\s*false\b/,
    message: 'TLS certificate verification disabled in PHP HTTP client',
  },
  {
    id: 'py_pickle_loads',
    rule: 'SEC-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.py',
    regex: /\bpickle\.loads?\s*\(/,
    message: 'Unsafe Python pickle deserialization',
  },
  {
    id: 'py_yaml_unsafe_load',
    rule: 'SEC-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.py',
    regex: /\byaml\.load\s*\((?![^)]*SafeLoader)/,
    message: 'yaml.load() called without SafeLoader (use yaml.safe_load())',
  },
  {
    id: 'py_torch_load_unrestricted',
    rule: 'SEC-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.py',
    regex: /\btorch\.load\s*\((?![^)]*weights_only\s*=\s*True)/,
    message: 'torch.load() called without weights_only=True (pickle RCE risk)',
  },
  {
    id: 'py_subprocess_shell_true',
    rule: 'SEC-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.py',
    regex: /\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*\bshell\s*=\s*True\b/,
    message: 'Python subprocess invoked with shell=True',
  },
  {
    id: 'java_jackson_default_typing',
    rule: 'SEC-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.java',
    regex: /\benableDefaultTyping\s*\(/,
    message: 'Jackson enableDefaultTyping() enables polymorphic deserialization RCE',
  },
  {
    id: 'java_object_input_stream',
    rule: 'SEC-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.java',
    regex: /\bnew\s+ObjectInputStream\s*\(/,
    message: 'Raw Java ObjectInputStream deserialization',
  },
  {
    id: 'prisma_raw_unsafe',
    rule: 'SEC-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\$(?:query|execute)RawUnsafe\s*\(/,
    message: 'Prisma unsafe raw SQL helper ($queryRawUnsafe/$executeRawUnsafe)',
  },
  {
    id: 'php_unsafe_unserialize',
    rule: 'SEC-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.php',
    regex: /\bunserialize\s*\((?![^)]*allowed_classes['"]?\s*=>\s*false)/,
    message: 'PHP unserialize() without allowed_classes => false',
  },
  {
    id: 'php_symfony_shell_commandline',
    rule: 'SEC-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.php',
    regex: /\bProcess::fromShellCommandline\s*\(/,
    message: 'Symfony Process::fromShellCommandline() invokes a shell',
  },
  {
    id: 'go_exec_shell_invocation',
    rule: 'SEC-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.go',
    regex: /\bexec\.Command(?:Context)?\s*\([^)]*["'`](?:sh|bash|cmd(?:\.exe)?)["'`]\s*,\s*["'`](?:-c|\/[cC])["'`]/,
    message: 'Go exec.Command invokes a shell interpreter',
  },
  {
    id: 'js_fallback_secret',
    rule: 'SEC-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\b(?:JWT_SECRET|SESSION_SECRET|AUTH_SECRET|SECRET_KEY|API_SECRET|APP_KEY)\b[^\n]{0,30}(?:\|\||\?\?)\s*['"][^'"]{3,}['"]/,
    message: 'Hardcoded fallback secret literal',
  },
  {
    id: 'py_fallback_secret',
    rule: 'SEC-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.py',
    regex: /os\.environ\.get\(\s*['"](?:SECRET_KEY|JWT_SECRET|SESSION_SECRET|API_SECRET)['"]\s*,\s*['"][^'"]{3,}['"]\s*\)/,
    message: 'Hardcoded fallback secret in os.environ.get()',
  },
  {
    id: 'laravel_unguarded_model',
    rule: 'SEC-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.php',
    regex: /\$guarded\s*=\s*\[\s*\]/,
    message: 'Eloquent mass-assignment guard disabled ($guarded = [])',
  },
  {
    id: 'jwt_alg_none',
    rule: 'SEC-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => CODE_EXTS.has(ext),
    regex: /\balgorithms?\s*[:=]\s*\[[^\]]*['"]none['"]/i,
    message: 'JWT verification permits alg="none"',
  },
  {
    id: 'nextjs_dangerously_allow_svg',
    rule: 'SEC-09',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => base.startsWith('next.config.') || JS_TS_EXTS.has(ext),
    regex: /\bdangerouslyAllowSVG\s*:\s*true\b/,
    message: 'Next.js Image Optimizer dangerouslyAllowSVG enabled',
  },
  {
    id: 'py_archive_extractall_unfiltered',
    rule: 'SEC-09',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.py',
    regex: /\.extractall\s*\((?![^)]*\bfilter\s*=)/,
    message: 'Unfiltered Python archive extractall() (Zip Slip / CVE-2025-4517 risk)',
  },
  {
    id: 'django_debug_true',
    rule: 'SEC-11',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.py',
    regex: /^\s*DEBUG\s*=\s*True\b/,
    message: 'Django DEBUG = True enabled',
  },
  {
    id: 'env_app_debug_true',
    rule: 'SEC-11',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => base.startsWith('.env') && !ENV_TEMPLATE_RE.test(base),
    regex: /^\s*APP_DEBUG\s*=\s*true\b/i,
    message: 'APP_DEBUG=true leaks stack traces and secrets in production',
  },
  {
    id: 'cors_wildcard_with_credentials',
    rule: 'SEC-15',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext) || ext === '.py',
    regex: /(?:origin\s*:\s*['"]\*['"][^\n]*credentials\s*:\s*true|credentials\s*:\s*true[^\n]*origin\s*:\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\][^\n]*allow_credentials\s*=\s*True|allow_credentials\s*=\s*True[^\n]*allow_origins\s*=\s*\[\s*['"]\*['"]\s*\])/,
    message: 'Wildcard CORS origin combined with credentials=true',
  },
  {
    id: 'django_wildcard_allowed_hosts',
    rule: 'SEC-15',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.py',
    regex: /\bALLOWED_HOSTS\s*=\s*\[\s*['"]\*['"]\s*\]/,
    message: 'Django ALLOWED_HOSTS wildcard permits Host header poisoning',
  },
  {
    id: 'laravel_wildcard_trust_proxies',
    rule: 'SEC-15',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.php',
    regex: /\btrustProxies\s*\([^)]*['"]\*['"]/,
    message: 'Laravel trustProxies("*") trusts spoofable forwarding headers',
  },
  {
    id: 'docker_privileged_container',
    rule: 'SEC-31',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => DOCKER_COMPOSE_RE.test(base),
    regex: /^\s*privileged\s*:\s*true\b/,
    message: 'Docker container runs in privileged mode',
  },
  {
    id: 'docker_exposed_db_port',
    rule: 'SEC-31',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => DOCKER_COMPOSE_RE.test(base),
    regex: /^\s*-\s*['"]?(?:0\.0\.0\.0:)?(?:5432:5432|6379:6379|27017:27017|3306:3306)['"]?\s*$/,
    message: 'Database/cache port bound to 0.0.0.0 (bind to 127.0.0.1 instead)',
  },
  {
    id: 'gha_pull_request_target',
    rule: 'SEC-32',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, _base, posixRel) => GITHUB_WORKFLOW_RE.test(posixRel),
    regex: /\bpull_request_target\b/,
    message: 'GitHub Actions pull_request_target trigger requires strict untrusted-PR isolation',
  },
  {
    id: 'firebase_open_rules',
    rule: 'SEC-36',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rules',
    regex: /\ballow\s+(?:read|write|get|list|create|update|delete)(?:\s*,\s*(?:read|write|get|list|create|update|delete))*\s*:\s*if\s+true\b/,
    message: 'Firebase rules allow unrestricted public access (if true)',
  },
  {
    id: 'supabase_grant_all_anon',
    rule: 'SEC-36',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\bGRANT\s+ALL\b[^\n]*\bTO\s+anon\b/i,
    message: 'Over-broad GRANT ALL ... TO anon privilege on database object',
  },
  {
    id: 'react_unsanitized_dangerous_html',
    rule: 'WEB-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:(?![^}]*(?:DOMPurify|sanitize))/,
    message: 'dangerouslySetInnerHTML used without visible sanitization',
  },
  {
    id: 'node_vm_run_in_context',
    rule: 'SEC-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext),
    regex: /\bvm\.runIn(?:New|This)?Context\s*\(/,
    message: 'Node.js vm.runIn*Context() is not a security sandbox for untrusted code',
  },
  {
    id: 'py_jwt_verify_signature_false',
    rule: 'SEC-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.py',
    regex: /['"]verify_signature['"]\s*:\s*False\b/,
    message: 'PyJWT signature verification explicitly disabled (verify_signature: False)',
  },
  {
    id: 'pip_extra_index_url',
    rule: 'SEC-12',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base, posixRel) =>
      REQUIREMENTS_RE.test(base) || DOCKERFILE_RE.test(base) || GITHUB_WORKFLOW_RE.test(posixRel),
    regex: /--extra-index-url\b/,
    message: 'pip --extra-index-url is vulnerable to Dependency Confusion across registries',
  },
  {
    id: 'supabase_rls_user_metadata',
    rule: 'SEC-36',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /auth\.jwt\(\)[^\n]*(?:->|->>)\s*['"]user_metadata['"]|\braw_user_meta_data\b/i,
    message: 'SQL/RLS references user-writable user_metadata (use app_metadata or a server-managed table)',
  },
  {
    id: 'iframe_sandbox_scripts_same_origin',
    rule: 'WEB-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) =>
      JS_TS_EXTS.has(ext) || ext === '.vue' || ext === '.svelte' || ext === '.html' || ext === '.php' || ext === '.twig',
    regex: /\bsandbox\s*=\s*['"][^'"]*(?:allow-scripts[^'"]*allow-same-origin|allow-same-origin[^'"]*allow-scripts)[^'"]*['"]/i,
    message: 'iframe combines allow-scripts and allow-same-origin (breaks sandbox isolation on same-origin content)',
  },
  {
    id: 'js_postmessage_wildcard',
    rule: 'WEB-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => JS_TS_EXTS.has(ext) || ext === '.vue' || ext === '.svelte',
    regex: /\bpostMessage\s*\([^\n;]+,\s*['"]\*['"]\s*(?:,[^\n)]*)?\)/,
    message: 'postMessage() uses wildcard "*" targetOrigin (specify an exact origin)',
  },
  {
    id: 'rust_command_shell_invocation',
    rule: 'SEC-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\bCommand::new\s*\(\s*"(?:sh|bash|cmd(?:\.exe)?)"\s*\)/,
    message: 'Rust Command::new() invokes a shell interpreter (pass binary and args directly)',
  },
  {
    id: 'rust_rustls_deprecated_ring',
    rule: 'SEC-31',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.rs',
    regex: /\brustls::crypto::ring::default_provider\s*\(/,
    message: 'rustls uses deprecated ring crypto provider (lacks hybrid PQC; triage as HARDENING toward aws_lc_rs unless constrained by CMake/NASM-free build targets)',
  },
];

function isCommentLine(lineText, ext, base = '') {
  const trimmed = lineText.trim();
  if (!trimmed) return true;
  if (
    base.startsWith('.env') ||
    REQUIREMENTS_RE.test(base) ||
    DOCKERFILE_RE.test(base) ||
    ext === '.py' ||
    ext === '.yml' ||
    ext === '.yaml' ||
    ext === ''
  ) {
    return trimmed.startsWith('#');
  }
  if (ext === '.sql') {
    return trimmed.startsWith('--') || trimmed.startsWith('/*');
  }
  if (ext === '.php') {
    if (trimmed.startsWith('#[')) return false; // PHP 8 attribute
    return trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('/*') || /^\*(?:\s|$)/.test(trimmed);
  }
  if (ext === '.vue' || ext === '.svelte' || ext === '.twig' || ext === '.html') {
    return trimmed.startsWith('<!--') || trimmed.startsWith('{#');
  }
  return trimmed.startsWith('//') || trimmed.startsWith('/*') || /^\*(?:\s|$)/.test(trimmed);
}

function isTestOrFixturePath(posixRel, base) {
  return TEST_DIR_RE.test(posixRel) || TEST_FILE_RE.test(base);
}

function isRedFlagCandidateFile(ext, base, posixRel) {
  return (
    CODE_EXTS.has(ext) ||
    ext === '.html' ||
    base.startsWith('.env') ||
    DOCKER_COMPOSE_RE.test(base) ||
    DOCKERFILE_RE.test(base) ||
    REQUIREMENTS_RE.test(base) ||
    GITHUB_WORKFLOW_RE.test(posixRel)
  );
}

function toPosixPath(p) {
  return p.split(path.sep).join('/');
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function walkFiles(dir, results = [], rootDir = dir) {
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
      const relPosix = toPosixPath(path.relative(rootDir, fullPath));
      if (INSTALLED_SKILLS_DIR_RE.test(relPosix)) continue;
      walkFiles(fullPath, results, rootDir);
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
  const maxRedFlags = Number.isInteger(options.maxRedFlags) && options.maxRedFlags >= 0 ? options.maxRedFlags : 100;
  const includeTests = Boolean(options.includeTests);
  const resolvedRoot = path.resolve(targetDir || '.');
  const allFiles = walkFiles(resolvedRoot);
  const fileCache = new Map();
  const stacks = detectStacks(allFiles, fileCache);
  const entryPoints = [];
  const redFlags = [];
  let skippedTestFiles = 0;

  for (const filePath of allFiles) {
    const ext = path.extname(filePath);
    const base = path.basename(filePath);
    const relPath = path.relative(resolvedRoot, filePath);
    const posixRel = toPosixPath(relPath);

    if (isManifestOrInfra(base, posixRel)) {
      const cat = GITHUB_WORKFLOW_RE.test(posixRel) ? 'ci_workflow' : 'infra_or_manifest';
      entryPoints.push({ file: posixRel, line: 1, categories: [cat] });
    }

    const scanCode = CODE_EXTS.has(ext);
    let applicableRedFlags = [];
    if (isRedFlagCandidateFile(ext, base, posixRel)) {
      if (!includeTests && isTestOrFixturePath(posixRel, base)) {
        skippedTestFiles++;
      } else {
        applicableRedFlags = RED_FLAG_RULES.filter((r) => r.matchFile(ext, base, posixRel));
      }
    }

    if (!scanCode && applicableRedFlags.length === 0) continue;

    const content = fileCache.get(filePath) ?? safeReadText(filePath);
    if (!content) continue;

    const lines = content.split(/\r?\n/);
    lines.forEach((lineText, idx) => {
      if (scanCode) {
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
      }

      if (applicableRedFlags.length > 0 && !isCommentLine(lineText, ext, base)) {
        for (const rf of applicableRedFlags) {
          if (rf.regex.test(lineText)) {
            redFlags.push({
              id: rf.id,
              rule: rf.rule,
              signal: rf.signal,
              requires_falsification: true,
              file: posixRel,
              line: idx + 1,
              message: rf.message,
            });
          }
        }
      }
    });
  }

  const summaryByCategory = {};
  for (const ep of entryPoints) {
    for (const cat of ep.categories) {
      summaryByCategory[cat] = (summaryByCategory[cat] || 0) + 1;
    }
  }
  const redFlagsByRule = {};
  for (const rf of redFlags) {
    redFlagsByRule[rf.rule] = (redFlagsByRule[rf.rule] || 0) + 1;
  }

  const truncated = maxEntries > 0 && entryPoints.length > maxEntries;
  const returned = truncated ? entryPoints.slice(0, maxEntries) : entryPoints;
  const redFlagsTruncated = maxRedFlags > 0 && redFlags.length > maxRedFlags;
  const returnedRedFlags = redFlagsTruncated ? redFlags.slice(0, maxRedFlags) : redFlags;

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
    red_flags_note: RED_FLAGS_NOTE,
    red_flags_include_tests: includeTests,
    red_flags_skipped_test_files: skippedTestFiles,
    total_red_flags: redFlags.length,
    returned_red_flags: returnedRedFlags.length,
    red_flags_truncated: redFlagsTruncated,
    red_flags_by_rule: redFlagsByRule,
    red_flags: returnedRedFlags,
  };
}

function scanRedFlags(targetDir = '.', options = {}) {
  const inv = buildInventory(targetDir, {
    maxEntries: 0,
    maxRedFlags: options.maxRedFlags ?? 100,
    includeTests: Boolean(options.includeTests),
  });
  return {
    target: inv.target,
    detected_stacks: inv.detected_stacks,
    total_files_scanned: inv.total_files_scanned,
    red_flags_note: inv.red_flags_note,
    include_tests: inv.red_flags_include_tests,
    skipped_test_files: inv.red_flags_skipped_test_files,
    total_red_flags: inv.total_red_flags,
    returned_red_flags: inv.returned_red_flags,
    truncated: inv.red_flags_truncated,
    red_flags_by_rule: inv.red_flags_by_rule,
    red_flags: inv.red_flags,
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
  let invWithTests;
  try {
    const fixtures = {
      '.github/workflows/deploy.yml': 'on: pull_request_target\njobs: {}\n',
      'apps/web/next.config.mjs': 'export default { images: { dangerouslyAllowSVG: true } };\n',
      'apps/nest/users.controller.ts': '@Controller("users")\n@Post()\nasync create() { return prisma.$queryRawUnsafe(q); }\n',
      'apps/go/main.go': 'import "text/template"\nr.POST("/orders", handler)\n_, _ = jwt.ParseWithClaims(tok, claims, keyFn)\n_ = &tls.Config{InsecureSkipVerify: true}\n_ = exec.Command("sh", "-c", cmd)\n_ = db.Raw(q)\n',
      'apps/gochi/main.go': 'r := chi.NewRouter()\nr.Get("/orders/{id}", getOrder)\nr.Post("/orders", createOrder)\n',
      'apps/java/UserController.java': '@RestController\npublic class UserController {\n  @GetMapping("/users/{id}") @PreAuthorize("hasRole(\'USER\')") public User get() { new SpelExpressionParser(); new RestTemplate(); return null; }\n}\n',
      'apps/rust/main.rs': '#[get("/orders/{id}")]\nasync fn get_order() { let _ = reqwest::get("https://x"); let _ = sqlx::raw_sql("SELECT 1"); }\nfn app() { Router::new().route("/pay", post(pay)); }\n',
      'apps/api/main.py': '@app.post("/pay")\ndef pay():\n    yaml.load("raw")\n    torch.load("m.pt")\n    httpx.get("https://x", verify=False)\n',
      'apps/php/routes.php': 'Route::post("/charge", fn() => unserialize($x));\n#[Route("/posts/{id}")]\n#[IsGranted("edit", "post")]\nHttp::withoutVerifying()->get($url);\n',
      'apps/php/view.twig': '<div>{{ bio | raw }}</div>\n',
      'apps/svelte/Page.svelte': '<div>{@html userHtml}</div>\n',
      'apps/vue/App.vue': '<div v-html="raw"></div>\n',
      'firestore.rules': 'match /users/{uid} { allow read, write: if true; }\n',
      'tests/auth.test.ts': 'const a = { rejectUnauthorized: false };\n',
      'apps/py/test_client.py': 'httpx.get("https://x", verify=False)\n',
      'apps/go/client_test.go': '_ = &tls.Config{InsecureSkipVerify: true}\n',
    };
    for (const [rel, content] of Object.entries(fixtures)) {
      const full = path.join(tmpDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
    }
    inv = buildInventory(tmpDir);
    invWithTests = buildInventory(tmpDir, { includeTests: true });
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
  assert(hasEntry('apps/go/main.go', 'auth_or_session'), 'inventories Go jwt.ParseWithClaims auth boundary');
  assert(hasEntry('apps/go/main.go', 'file_upload_or_ssrf'), 'inventories Go InsecureSkipVerify TLS/SSRF sink');
  assert(hasEntry('apps/go/main.go', 'injection_or_deserialization_sink'), 'inventories Go text/template, exec.Command, and db.Raw sinks');
  assert(hasEntry('apps/gochi/main.go', 'http_route_handler'), 'inventories Go chi r.Get/r.Post');
  assert(hasEntry('apps/java/UserController.java', 'http_route_handler'), 'inventories Java Spring @RestController/@GetMapping');
  assert(hasEntry('apps/java/UserController.java', 'auth_or_session'), 'inventories Java Spring @PreAuthorize');
  assert(hasEntry('apps/java/UserController.java', 'injection_or_deserialization_sink'), 'inventories Java SpelExpressionParser sink');
  assert(hasEntry('apps/java/UserController.java', 'file_upload_or_ssrf'), 'inventories Java RestTemplate SSRF sink');
  assert(hasEntry('apps/rust/main.rs', 'http_route_handler'), 'inventories Rust actix #[get] and axum .route()');
  assert(hasEntry('apps/rust/main.rs', 'file_upload_or_ssrf'), 'inventories Rust reqwest:: SSRF sink');
  assert(hasEntry('apps/rust/main.rs', 'injection_or_deserialization_sink'), 'inventories Rust sqlx::raw_sql sink');
  assert(hasEntry('apps/api/main.py', 'injection_or_deserialization_sink'), 'inventories yaml.load("raw") and torch.load()');
  assert(hasEntry('apps/api/main.py', 'file_upload_or_ssrf'), 'inventories Python httpx.get / verify=False sink');
  assert(hasEntry('apps/php/routes.php', 'injection_or_deserialization_sink'), 'inventories PHP unserialize($x)');
  assert(hasEntry('apps/php/routes.php', 'http_route_handler'), 'inventories Laravel Route::post and Symfony #[Route]');
  assert(hasEntry('apps/php/routes.php', 'auth_or_session'), 'inventories Symfony #[IsGranted] auth boundary');
  assert(hasEntry('apps/php/routes.php', 'file_upload_or_ssrf'), 'inventories Laravel Http::withoutVerifying SSRF/TLS sink');
  assert(hasEntry('apps/php/view.twig', 'injection_or_deserialization_sink'), 'inventories Twig {{ ... | raw }} sink');
  assert(hasEntry('apps/svelte/Page.svelte', 'injection_or_deserialization_sink'), 'inventories Svelte {@html}');
  assert(hasEntry('apps/vue/App.vue', 'injection_or_deserialization_sink'), 'inventories Vue v-html');
  assert(hasEntry('firestore.rules', 'firebase_rules'), 'inventories Firestore multi-verb allow read, write:');
  assert(inv.summary_by_category.http_route_handler >= 2, 'computes summary_by_category counts');
  const hasRedFlag = (file, id) => inv.red_flags.some((rf) => rf.file === file && rf.id === id);
  assert(hasRedFlag('apps/web/next.config.mjs', 'nextjs_dangerously_allow_svg'), 'flags dangerouslyAllowSVG in next.config.mjs');
  assert(hasRedFlag('apps/go/main.go', 'tls_go_insecure_skip_verify'), 'flags Go InsecureSkipVerify red flag');
  assert(hasRedFlag('apps/api/main.py', 'tls_python_verify_false'), 'flags Python verify=False red flag');
  assert(hasRedFlag('apps/php/routes.php', 'tls_php_verify_disabled'), 'flags Laravel Http::withoutVerifying red flag');
  assert(hasRedFlag('firestore.rules', 'firebase_open_rules'), 'flags open Firestore allow read, write: if true');
  assert(hasRedFlag('.github/workflows/deploy.yml', 'gha_pull_request_target'), 'flags GitHub Actions pull_request_target');
  assert(
    isNonEmptyString(inv.red_flags_note) &&
      inv.red_flags.every((rf) => rf.signal === 'HIGH_RISK_PATTERN' && rf.requires_falsification === true),
    'annotates red_flags with heuristic signal and requires_falsification'
  );
  assert(
    inv.red_flags_skipped_test_files === 3 &&
      !inv.red_flags.some((rf) => rf.file === 'tests/auth.test.ts' || rf.file === 'apps/py/test_client.py' || rf.file === 'apps/go/client_test.go'),
    'skips test/fixture files from red_flags by default'
  );
  assert(
    invWithTests.red_flags_include_tests === true &&
      invWithTests.red_flags_skipped_test_files === 0 &&
      invWithTests.red_flags.some((rf) => rf.file === 'tests/auth.test.ts' && rf.id === 'tls_reject_unauthorized_false') &&
      invWithTests.red_flags.some((rf) => rf.file === 'apps/py/test_client.py' && rf.id === 'tls_python_verify_false') &&
      invWithTests.red_flags.some((rf) => rf.file === 'apps/go/client_test.go' && rf.id === 'tls_go_insecure_skip_verify'),
    'scans test/fixture files when includeTests is enabled'
  );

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
    'Usage:\n  node audit-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--include-tests] [--fail-on-red-flags]\n  node audit-guard.cjs validate <findings.json> [--root <dir>]\n  node audit-guard.cjs self-test'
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
    let maxRedFlags = 100;
    let includeTests = false;
    let failOnRedFlags = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--help' || arg === '-h') {
        printUsage();
        process.exit(0);
      } else if (arg === '--include-tests') {
        includeTests = true;
      } else if (arg === '--fail-on-red-flags') {
        failOnRedFlags = true;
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
      } else if (arg === '--max-red-flags') {
        const nextVal = rest[++i];
        if (nextVal === undefined || nextVal.startsWith('-')) {
          console.error('Missing value for --max-red-flags.');
          process.exit(1);
        }
        const parsed = Number(nextVal);
        if (!Number.isInteger(parsed) || parsed < 0) {
          console.error('Invalid --max-red-flags value (expected non-negative integer).');
          process.exit(1);
        }
        maxRedFlags = parsed;
      } else if (arg.startsWith('-')) {
        console.error(`Unknown option for inventory: ${arg}`);
        printUsage();
        process.exit(1);
      } else {
        targetDir = arg;
      }
    }
    const result = buildInventory(targetDir, { maxEntries, maxRedFlags, includeTests });
    console.log(JSON.stringify(result, null, 2));
    if (failOnRedFlags && result.total_red_flags > 0) process.exit(2);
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

module.exports = { buildInventory, scanRedFlags, validateFindings, isValidSecRule, isTestOrFixturePath, RED_FLAG_RULES };
