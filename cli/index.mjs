#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  LEGACY_NAME_FOR_SKILL,
  LEGACY_SKILL_ALIASES,
  OWNERSHIP_MARKER,
  TARGETS,
  isSeviaOwned,
  resolvePointerFile,
  resolveSkills,
  resolveTargets,
} from "./targets.mjs";
import { createPalette, detectTheme } from "./theme.mjs";
import { getSymbols, renderError, renderInlineHeader, renderNoteBox, renderOutro } from "./ui.mjs";
import { classifyCargoToml, runDoctor } from "./doctor.mjs";
import {
  INTEGRITY_ALGORITHM,
  LINE_ENDING_NORMALIZATION,
  collectDirectoryHashes,
  compareHashMaps,
  verifyInstalledSkillIntegrity,
  verifyLegacySkillIntegrity,
} from "./integrity.mjs";
import { GITHUB_MAX_RESULTS_PER_RUN, buildSarifLog } from "./sarif.mjs";
import { runTui } from "./tui.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, "..");
const SKILLS_ROOT = path.join(PKG_ROOT, "skills");
const GUARD_SCRIPTS = {
  web: path.join(SKILLS_ROOT, "sevia-web-security", "scripts", "audit-guard.cjs"),
  mobile: path.join(SKILLS_ROOT, "sevia-mobile-security", "scripts", "mobile-guard.cjs"),
  desktop: path.join(SKILLS_ROOT, "sevia-desktop-security", "scripts", "desktop-guard.cjs"),
  cloud: path.join(SKILLS_ROOT, "sevia-cloud-security", "scripts", "cloud-guard.cjs"),
  data: path.join(SKILLS_ROOT, "sevia-data-security", "scripts", "data-guard.cjs"),
};
const GUARD_ORDER = ["web", "mobile", "desktop", "cloud", "data"];
const VALID_PLATFORMS = new Set(["auto", "web", "mobile", "desktop", "cloud", "data", "all"]);
const VALID_FORMATS = new Set(["json", "sarif"]);
const PKG = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, "package.json"), "utf8"));

const GUARD_SUBCOMMANDS = new Set(["inventory", "validate", "self-test"]);
const DETECT_IGNORE_DIRS = new Set([
  ".git",
  "node_modules",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".expo",
  ".dart_tool",
  ".gradle",
  "Pods",
  "DerivedData",
  "coverage",
  "vendor",
  "__pycache__",
  ".venv",
  "venv",
]);
const DETECT_BUILD_OUTPUT_DIRS = new Set(["dist", "build", "out", "target"]);
const DETECT_BACKEND_SOURCE_EXTS = new Set([".py", ".php", ".twig", ".go"]);
const DETECT_TEST_DIR_RE = /(?:^|\/)(?:tests?(?:[_-][a-z0-9_-]+)?|__tests__|__mocks__|fixtures?|e2e)(?:\/|$)/i;
const DETECT_EXAMPLE_DIR_RE = /(?:^|\/)examples?(?:\/|$)/i;
const DETECT_TEST_FILE_RE = /(?:\.(?:test|spec|e2e)\.[^.]+$|_test\.(?:go|rs|py|dart|sql|tf|tofu)$|^(?:test_.*|.*_test)\.py$|(?:Test|Tests|IT)\.(?:java|php|kt|swift|cs|m|mm)$)/;
const DETECT_MANIFEST_NAMES = new Set([
  "package.json",
  "Cargo.toml",
  "pom.xml",
  "build.gradle",
  "build.gradle.kts",
  "settings.gradle",
  "settings.gradle.kts",
  "pyproject.toml",
  "setup.py",
  "go.mod",
  "composer.json",
  "CMakeLists.txt",
  "Makefile",
  "pubspec.yaml",
  "tsconfig.json",
  "build.sbt",
  "wails.json",
  "tauri.conf.json",
  "tauri.conf.toml",
  "Chart.yaml",
  "Pulumi.yaml",
  "Pulumi.yml",
  "cdk.json",
  "terragrunt.hcl",
  "kustomization.yaml",
  "kustomization.yml",
  "serverless.yml",
  "serverless.yaml",
  "samconfig.toml",
  "schema.prisma",
  "prisma.config.ts",
  "prisma.config.js",
  "alembic.ini",
  "flyway.conf",
  "flyway.toml",
  "liquibase.properties",
  "liquibase.yml",
  "liquibase.yaml",
  "ormconfig.json",
  ".sequelizerc",
  "hibernate.cfg.xml",
  "airflow.cfg",
  "rabbitmq.conf",
  "pg_hba.conf",
  "postgresql.conf",
  "postgres.conf",
  "pg_service.conf",
  "proxysql.cnf",
  "redis.conf",
  "valkey.conf",
  "mongod.conf",
  "my.cnf",
  "mariadb.cnf",
  "dbt_project.yml",
  "dbt_project.yaml",
]);
function isDetectManifestEntry(entry) {
  if (DETECT_MANIFEST_NAMES.has(entry.name)) return true;
  if (entry.isFile() && /\.(?:tf|tofu|bicep|csproj|fsproj|vbproj|sln|wixproj)$/i.test(entry.name)) return true;
  if (entry.isDirectory() && /\.(?:xcodeproj|xcworkspace)$/i.test(entry.name)) return true;
  return false;
}
const INSTALLED_SKILLS_DIR_RE = /(?:^|\/)\.[^/]+\/skills(?:\/|$)/i;
const IOS_PATH_RE = /(?:^|\/)(?:ios|src-tauri\/gen\/apple)\//i;
const MACOS_PATH_RE = /(?:^|\/)macos\//i;
const WIN_MANIFEST_CONTENT_RE = /(?:requestedExecutionLevel|schemas-microsoft-com:asm|<assembly\b)/i;
const CSPROJ_DESKTOP_RE = /<(?:UseWPF|UseWinUI|UseWindowsForms)>\s*true\s*<\/(?:UseWPF|UseWinUI|UseWindowsForms)>|<PackageReference\b[^>]*Include\s*=\s*["']Avalonia(?:\.[^"']*)?["']/i;
const QT_CMAKE_RE = /find_package\s*\(\s*Qt[56]\b|\bQt[56]::(?:Widgets|Quick|WebEngineWidgets|Qml)\b/i;
const QT_PRO_RE = /^\s*QT\s*\+=/m;
const INFO_PLIST_RE = /(?:^|[-_A-Za-z0-9])Info(?:-[A-Za-z0-9_.]+)?\.plist$/i;
const IOS_PLIST_CONTENT_RE = /<key>\s*(?:LSRequiresIPhoneOS|UIRequiredDeviceCapabilities|UILaunchStoryboardName)\s*<\/key>/i;
const MACOS_PLIST_CONTENT_RE =
  /<key>\s*(?:LSMinimumSystemVersion|NSMainNibFile|NSPrincipalClass|SUFeedURL|SUPublicEDKey|LSUIElement|LSApplicationCategoryType|NSAppleScriptEnabled)\s*<\/key>/i;
const TAURI_CONF_RE = /^tauri(?:\.[a-z0-9_-]+)?\.conf\.(?:json5?|toml)$/i;
const REVERSE_DNS_FLATPAK_RE = /^[a-z]{2,12}\.[a-z0-9_-]+\.[a-z0-9_.-]+\.(?:json|ya?ml)$/i;
const FLATPAK_ID_KEY_RE = /["']?(?:app-id|id)["']?\s*:/;
const FLATPAK_FINISH_ARGS_RE = /["']?finish-args["']?\s*:/;
const ENV_TEMPLATE_FILE_RE = /\.(?:example|sample|template|dist)$/i;
const PY_DESKTOP_MANIFEST_RE = /\b(?:PySide6|PyQt6|PySide2|PyQt5|PyInstaller|customtkinter|wxPython|flet)\b/i;
const JVM_DESKTOP_MANIFEST_RE = /\b(?:javafx|org\.jetbrains\.compose|compose\.desktop|jcef|jpackage)\b/;
const COMPOSE_FILE_RE = /^(?:docker-)?compose(?:[._-][a-z0-9_-]+)?\.ya?ml$/i;
const DOCKERFILE_NAME_RE = /^(?:(?:Dockerfile|Containerfile)(?:[._-][a-z0-9_-]+)?|[^/]+\.(?:dockerfile|containerfile))$/i;
const MCP_DESKTOP_CONFIG_RE = /^(?:\.?mcp\.json|claude_desktop_config\.json)$/i;
const OLLAMA_DESKTOP_CONTENT_RE =
  /\b(?:OLLAMA_HOST|OLLAMA_ORIGINS)\b|(?:^|[\s'"=])(?:(?:(?:index\.|registry-1\.)?docker\.io\/)?ollama\/ollama)(?=$|[\s'":@,;}\)\]])/i;
const CLOUD_K8S_APIVERSION_RE = /\bapiVersion\s*:/;
const CLOUD_K8S_KIND_RE =
  /^kind\s*:\s*(?:Deployment|DaemonSet|StatefulSet|Pod|Job|CronJob|ReplicaSet|ClusterRole|ClusterRoleBinding|Role|RoleBinding|Secret|ConfigMap|Ingress|HTTPRoute|Gateway|ReferenceGrant|NetworkPolicy|ServiceAccount|Application|ApplicationSet|AppProject|Kustomization|HelmRelease|GitRepository|OCIRepository|HelmRepository|Bucket|Receiver|Alert|Provider|ClusterPolicy|Policy|PolicyException|CleanupPolicy|NamespacedValidatingPolicy|NamespacedMutatingPolicy|NamespacedGeneratingPolicy|ValidatingAdmissionPolicy|ExternalSecret|SecretStore)\b/m;
const CFN_CONTENT_RE = /^\s*["']?AWSTemplateFormatVersion["']?\s*:/m;
const ARM_CONTENT_RE = /"\$schema"\s*:\s*"https?:\/\/schema\.management\.azure\.com\/schemas\//i;
const DATA_YAML_OR_PROPS_CONTENT_RE =
  /\b(?:allow\.everyone\.if\.no\.acl\.found|KAFKA_(?:CFG_)?(?:ALLOW_EVERYONE_IF_NO_ACL_FOUND|(?:ADVERTISED_)?LISTENERS)|xpack\.security\.enabled|plugins\.security\.disabled|DISABLE_SECURITY_PLUGIN|spring\.jpa\.show-sql|hibernate\.show_sql)\b/;
const DATA_PY_MANIFEST_RE =
  /(?:^|[\s"'\[,;])(?:sqlalchemy|alembic|celery|psycopg|psycopg2(?:-binary)?|pymongo|dbt-core|apache-airflow|pyspark)(?:$|[\s"'\]<>=!~;,])/im;
const DATA_NODE_PKG_DEPS = [
  "prisma",
  "@prisma/client",
  "drizzle-orm",
  "typeorm",
  "sequelize",
  "pg",
  "mysql2",
  "mongodb",
  "mongoose",
  "ioredis",
  "kafkajs",
  "@qdrant/js-client-rest",
  "@elastic/elasticsearch",
  "@opensearch-project/opensearch",
];
function isCloudK8sYamlContent(raw) {
  return CLOUD_K8S_APIVERSION_RE.test(raw) && CLOUD_K8S_KIND_RE.test(raw);
}
const GUARD_MAX_BUFFER = 16 * 1024 * 1024;
const MAX_DETECT_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FINDINGS_FILE_BYTES = 10 * 1024 * 1024;

function sanitizeDisplayPath(raw) {
  return String(raw ?? "")
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/[\x00-\x1f\x7f-\x9f\u00ad\u2028\u2029\p{Default_Ignorable_Code_Point}]/gu, "");
}

function assertNotSymlink(targetPath) {
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to follow symlink: ${sanitizeDisplayPath(targetPath)}`);
    }
  } catch (err) {
    if (err && err.code === "ENOENT") return;
    throw err;
  }
}

function isPathWithin(basePath, candidatePath) {
  const normBase = process.platform === "win32" || process.platform === "darwin" ? basePath.toLowerCase() : basePath;
  const normCand = process.platform === "win32" || process.platform === "darwin" ? candidatePath.toLowerCase() : candidatePath;
  const prefix = normBase.endsWith(path.sep) ? normBase : normBase + path.sep;
  return normCand === normBase || normCand.startsWith(prefix);
}

function assertSafeRootAncestors(targetRoot, explicitBase = null) {
  const resolved = path.resolve(targetRoot);
  const cwd = path.resolve(process.cwd());
  const tmpRoot = path.resolve(os.tmpdir());
  const homeRoot = path.resolve(os.homedir());
  let walkBase = explicitBase ? path.resolve(explicitBase) : path.parse(resolved).root;
  if (!explicitBase || !isPathWithin(walkBase, resolved)) {
    if (isPathWithin(cwd, resolved)) walkBase = cwd;
    else if (isPathWithin(tmpRoot, resolved)) walkBase = tmpRoot;
    else if (isPathWithin(homeRoot, resolved)) walkBase = homeRoot;
    else walkBase = path.parse(resolved).root;
  }
  const rel = path.relative(walkBase, resolved);
  const segs = rel ? rel.split(path.sep).filter(Boolean) : [];
  let cur = walkBase;
  for (const seg of segs) {
    cur = path.join(cur, seg);
    if (process.platform === "darwin" && /^\/(?:var|tmp|etc)$/.test(cur)) continue;
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === "ENOENT") break;
      throw err;
    }
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to follow symlink: ${sanitizeDisplayPath(cur)}`);
    }
  }
}

function assertNoSymlinkEscape(baseDir, targetPath) {
  const absBase = path.resolve(baseDir);
  const absTarget = path.resolve(targetPath);
  if (!isPathWithin(absBase, absTarget)) {
    throw new Error(`Path escapes target root: ${sanitizeDisplayPath(targetPath)}`);
  }
  assertNotSymlink(absBase);
  // If absBase does not exist yet (e.g., new nested customDir), verify no existing ancestor along its chain is a symlink
  let realBase = absBase;
  if (fs.existsSync(absBase)) {
    realBase = fs.realpathSync(absBase);
  } else {
    let probe = absBase;
    const missingTail = [];
    while (probe && !fs.existsSync(probe)) {
      const parent = path.dirname(probe);
      if (parent === probe) break;
      missingTail.unshift(path.basename(probe));
      probe = parent;
    }
    if (probe && fs.existsSync(probe)) {
      assertNotSymlink(probe);
      realBase = path.join(fs.realpathSync(probe), ...missingTail);
    }
  }
  const rel = path.relative(absBase, absTarget);
  const segs = rel ? rel.split(path.sep).filter(Boolean) : [];
  let cur = realBase;
  for (const seg of segs) {
    cur = path.join(cur, seg);
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === "ENOENT") break;
      throw err;
    }
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to follow symlink: ${sanitizeDisplayPath(cur)}`);
    }
    const realCur = fs.realpathSync(cur);
    if (!isPathWithin(realBase, realCur)) {
      throw new Error(`Path escapes target root: ${sanitizeDisplayPath(cur)}`);
    }
  }
}

function readSmallRegularFile(filePath, maxBytes = MAX_DETECT_FILE_BYTES) {
  try {
    const st = fs.lstatSync(filePath);
    if (!st.isFile() || st.isSymbolicLink() || st.size > maxBytes) return null;
    return fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
  } catch {
    return null;
  }
}

function printHelp(themeMode) {
  const palette = createPalette(themeMode);
  renderInlineHeader(PKG.name, PKG.version, palette);
  renderNoteBox(
    "Usage",
    [
      `${palette.fg(`npx ${PKG.name}`)} ${palette.muted("[options | subcommand]")}`,
      "",
      palette.boldFg("Installer Options"),
      `${palette.accent("--skill <list>")}       sevia-web-security, sevia-mobile-security, sevia-desktop-security,`,
      `                     sevia-cloud-security, sevia-data-security, or all`,
      `${palette.accent("--target <name>")}      agents | claude | cursor | gemini | devin |`,
      `                     kiro | qoder | windsurf | copilot | all`,
      `${palette.accent("--custom-dir <path>")}  Install into a custom skills root directory`,
      `${palette.accent("--global")}             Install into user home global skills directory`,
      `${palette.accent("--dir <path>")}         Target project directory (default: cwd)`,
      `${palette.accent("--theme <mode>")}       Color theme: auto | dark | light`,
      `${palette.accent("--update")}             Cleanly replace existing installed skill files`,
      `${palette.accent("--uninstall")}          Remove selected skill(s) from target directory`,
      `${palette.accent("--force")}              Overwrite/remove unverified or modified skill folders`,
      `${palette.accent("--yes, -y")}            Confirm non-interactive --force --custom-dir`,
      `${palette.accent("--strict")}             Exit non-zero on --doctor if installed skills have SHA-256 drift`,
      `${palette.accent("--doctor")}             Read-only stack & installed skills diagnostics`,
      `${palette.accent("--version, -v")}        Print version`,
      `${palette.accent("--help, -h")}           Show this help`,
      "",
      palette.boldFg("Audit Guard Subcommands"),
      `${palette.accent("inventory [path]")}     Map entry points & red flags (--platform, --format json|sarif, --output <file>, --compact, --fail-on-red-flags, --include-tests)`,
      `${palette.accent("validate <file>")}      Validate structured findings JSON (--platform, --root <dir>, --require-snippet, --allow-unverified-locations)`,
      `${palette.accent("self-test")}            Run built-in unit tests across web, mobile, desktop, cloud, and data guards`,
      `${palette.accent("--platform <mode>")}    Guard target: auto | web | mobile | desktop | cloud | data | all (default: auto)`,
    ],
    palette
  );
  renderOutro(
    `Examples: ${palette.muted(`npx ${PKG.name}  ·  npx ${PKG.name} inventory .  ·  npx ${PKG.name} --doctor`)}`,
    palette
  );
}

function expandHome(rawPath) {
  if (typeof rawPath !== "string") return rawPath;
  if (rawPath === "~") return os.homedir();
  if (rawPath.startsWith("~/") || rawPath.startsWith("~\\")) {
    return path.join(os.homedir(), rawPath.slice(2));
  }
  return rawPath;
}

function parseArgs(argv) {
  const opts = {
    skill: null,
    target: null,
    customDir: null,
    global: false,
    dir: process.cwd(),
    theme: "auto",
    update: false,
    uninstall: false,
    force: false,
    yes: false,
    strict: false,
    doctor: false,
    help: false,
    version: false,
  };
  const takeValue = (flag, idx) => {
    const val = argv[idx];
    if (val === undefined || val.startsWith("--")) {
      renderError(`Missing value for ${flag}.`);
      process.exit(1);
    }
    return val;
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") opts.help = true;
    else if (arg === "--version" || arg === "-v") opts.version = true;
    else if (arg === "--doctor") opts.doctor = true;
    else if (arg === "--global" || arg === "-g") opts.global = true;
    else if (arg === "--update") opts.update = true;
    else if (arg === "--uninstall") opts.uninstall = true;
    else if (arg === "--force") opts.force = true;
    else if (arg === "--yes" || arg === "-y") opts.yes = true;
    else if (arg === "--strict") opts.strict = true;
    else if (arg === "--skill" || arg === "--skills") opts.skill = takeValue(arg, ++i);
    else if (arg === "--target") opts.target = takeValue(arg, ++i);
    else if (arg === "--custom-dir") opts.customDir = takeValue(arg, ++i);
    else if (arg === "--theme") opts.theme = takeValue(arg, ++i);
    else if (arg === "--dir") opts.dir = path.resolve(expandHome(takeValue(arg, ++i)));
    else {
      renderError(`Unknown option: ${sanitizeDisplayPath(arg)}`);
      process.exit(1);
    }
  }
  if (!["auto", "dark", "light"].includes(opts.theme.toLowerCase())) {
    renderError(`Invalid --theme "${sanitizeDisplayPath(opts.theme)}". Allowed: auto, dark, light.`);
    process.exit(1);
  }
  return opts;
}

function copyDir(src, dest, cleanReplace = false, guardBase = path.dirname(dest), expectedHashes = null) {
  assertNoSymlinkEscape(guardBase, dest);
  const parent = path.dirname(dest);
  fs.mkdirSync(parent, { recursive: true });
  assertNoSymlinkEscape(guardBase, dest);
  const srcHashes = expectedHashes || collectDirectoryHashes(src);
  const replaceExisting = cleanReplace && fs.existsSync(dest);
  const tmp = fs.mkdtempSync(path.join(parent, `.${path.basename(dest)}.tmp-`));
  let backup = null;
  let hasBackup = false;

  const restoreBackup = () => {
    if (hasBackup && backup && fs.existsSync(backup)) {
      try {
        if (fs.existsSync(dest)) fs.rmSync(dest, { recursive: true, force: true });
        try {
          fs.renameSync(backup, dest);
        } catch {
          fs.cpSync(backup, dest, { recursive: true, force: true });
          fs.rmSync(backup, { recursive: true, force: true });
        }
        hasBackup = false;
      } catch {
        // Preserve backup on disk if restore fails
      }
    }
  };

  try {
    fs.cpSync(src, tmp, { recursive: true, force: true });
    const stagedHashes = collectDirectoryHashes(tmp);
    const stagedDiff = compareHashMaps(srcHashes, stagedHashes);
    if (!stagedDiff.ok) {
      throw new Error(`Staged copy verification failed for ${sanitizeDisplayPath(dest)}: ${formatIntegrityDiff(stagedDiff)}`);
    }

    if (replaceExisting) {
      backup = fs.mkdtempSync(path.join(parent, `.${path.basename(dest)}.bak-`));
      fs.rmSync(backup, { recursive: true, force: true });
      try {
        fs.renameSync(dest, backup);
        hasBackup = true;
      } catch (err) {
        if (err && (err.code === "EPERM" || err.code === "EBUSY" || err.code === "EXDEV")) {
          fs.cpSync(dest, backup, { recursive: true, force: true });
          hasBackup = true;
          fs.rmSync(dest, { recursive: true, force: true });
        } else {
          throw err;
        }
      }
    }

    try {
      fs.renameSync(tmp, dest);
    } catch (err) {
      if (err && (err.code === "EPERM" || err.code === "EBUSY" || err.code === "EXDEV")) {
        try {
          fs.cpSync(tmp, dest, { recursive: true, force: true });
        } catch (cpErr) {
          if (replaceExisting) restoreBackup();
          else if (fs.existsSync(dest)) fs.rmSync(dest, { recursive: true, force: true });
          throw cpErr;
        }
      } else {
        if (replaceExisting) restoreBackup();
        throw err;
      }
    }

    const destHashes = collectDirectoryHashes(dest);
    const destDiff = compareHashMaps(srcHashes, destHashes);
    if (!fs.existsSync(path.join(dest, "SKILL.md")) || !destDiff.ok) {
      if (replaceExisting) restoreBackup();
      else if (fs.existsSync(dest)) fs.rmSync(dest, { recursive: true, force: true });
      throw new Error(
        `Installed copy verification failed for ${sanitizeDisplayPath(dest)}: ${formatIntegrityDiff(destDiff)}`
      );
    }

    if (hasBackup && backup && fs.existsSync(backup)) {
      fs.rmSync(backup, { recursive: true, force: true });
    }
    return destHashes;
  } finally {
    if (fs.existsSync(tmp)) {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  }
}

const KNOWN_SKILL_ORDER = [
  "sevia-web-security",
  "sevia-mobile-security",
  "sevia-desktop-security",
  "sevia-cloud-security",
  "sevia-data-security",
];
const POINTER_START = "<!-- sevia:start -->";
const POINTER_END = "<!-- sevia:end -->";

const SKILL_GUARD_SCRIPT = {
  "sevia-web-security": "sevia-web-security/scripts/audit-guard.cjs",
  "sevia-mobile-security": "sevia-mobile-security/scripts/mobile-guard.cjs",
  "sevia-desktop-security": "sevia-desktop-security/scripts/desktop-guard.cjs",
  "sevia-cloud-security": "sevia-cloud-security/scripts/cloud-guard.cjs",
  "sevia-data-security": "sevia-data-security/scripts/data-guard.cjs",
};

function extractSkillsFromPointerBlock(block) {
  const found = [];
  for (const s of KNOWN_SKILL_ORDER) {
    if (block.includes(`\`${s}\``)) found.push(s);
  }
  for (const [legacy, mapped] of Object.entries(LEGACY_SKILL_ALIASES)) {
    if (block.includes(`\`${legacy}\``)) found.push(mapped);
  }
  return [...new Set(found)];
}

function buildPointerBlock(skillKeys, relRoot = null) {
  const ordered = KNOWN_SKILL_ORDER.filter((s) => skillKeys.includes(s));
  const finalList = ordered.length > 0 ? ordered : [...new Set(skillKeys)];
  const guardCmds = relRoot
    ? finalList
        .filter((s) => SKILL_GUARD_SCRIPT[s])
        .map((s) => `\`node ${relRoot.replace(/\\/g, "/")}/${SKILL_GUARD_SCRIPT[s]} inventory .\``)
    : ["`npx sevia inventory .`"];
  const auditGuardLine =
    guardCmds.length > 0
      ? `\n2. Run ${guardCmds.join(" / ")} during read-only audits to map entry points and heuristic red flags deterministically.`
      : "";
  return `${POINTER_START}\n## Security Skills (sevia)\n\nWhen designing, writing, editing, or auditing web, mobile, desktop, cloud/IaC, or database/privacy code:\n1. Apply the installed security skill(s): ${finalList.map((s) => `\`${s}\``).join(", ")}.${auditGuardLine}\n${POINTER_END}`;
}

function appendPointerIfMissing(dir, pointerFile, skillKeys, relRoot, palette) {
  const sym = getSymbols(palette);
  const fullPath = path.join(dir, pointerFile);
  assertNoSymlinkEscape(dir, fullPath);
  const safePointer = sanitizeDisplayPath(pointerFile);
  if (fs.existsSync(fullPath)) {
    const existing = fs.readFileSync(fullPath, "utf8");
    const managedRe = /<!-- sevia:start -->[\s\S]*?<!-- sevia:end -->/;
    const legacyRe = /## Security Skills \(sevia\)[\s\S]*?(?=\r?\n##\s|$)/;
    const match = managedRe.exec(existing) || legacyRe.exec(existing);
    if (match) {
      const currentBlock = match[0];
      const existingSkills = extractSkillsFromPointerBlock(currentBlock);
      const merged = [...new Set([...existingSkills, ...skillKeys])];
      const updatedBlock = buildPointerBlock(merged, relRoot);
      if (currentBlock === updatedBlock) {
        return `${sym.done}  ${safePointer} ${palette.muted("already references selected sevia skills")}`;
      }
      const nextContent =
        existing.slice(0, match.index) + updatedBlock + existing.slice(match.index + currentBlock.length);
      fs.writeFileSync(fullPath, nextContent, "utf8");
      return `${sym.ok}  Updated sevia pointer in ${palette.fg(safePointer)}`;
    }
    const sep = existing.endsWith("\n") ? "\n" : "\n\n";
    fs.appendFileSync(fullPath, `${sep}${buildPointerBlock(skillKeys, relRoot)}\n`, "utf8");
    return `${sym.ok}  Appended pointer to ${palette.fg(safePointer)}`;
  }
  fs.writeFileSync(fullPath, `# Agent Instructions\n\n${buildPointerBlock(skillKeys, relRoot)}\n`, "utf8");
  return `${sym.ok}  Created ${palette.fg(safePointer)} with skill pointer`;
}

function cleanupPointerOnUninstall(dir, pointerFile, removedSkillKeys, relRoot, palette) {
  const sym = getSymbols(palette);
  const fullPath = path.join(dir, pointerFile);
  if (!fs.existsSync(fullPath)) return null;
  assertNoSymlinkEscape(dir, fullPath);
  const safePointer = sanitizeDisplayPath(pointerFile);
  const existing = fs.readFileSync(fullPath, "utf8");
  const managedRe = /<!-- sevia:start -->[\s\S]*?<!-- sevia:end -->/;
  const match = managedRe.exec(existing);
  if (!match) return null;

  const currentBlock = match[0];
  const existingSkills = extractSkillsFromPointerBlock(currentBlock);
  const remaining = existingSkills.filter((s) => !removedSkillKeys.includes(s));

  if (remaining.length > 0) {
    const updatedBlock = buildPointerBlock(remaining, relRoot);
    if (updatedBlock === currentBlock) return null;
    const nextContent =
      existing.slice(0, match.index) + updatedBlock + existing.slice(match.index + currentBlock.length);
    fs.writeFileSync(fullPath, nextContent, "utf8");
    return `${sym.ok}  Updated sevia pointer in ${palette.fg(safePointer)}`;
  }
  if (remaining.length === existingSkills.length) return null;

  const before = existing.slice(0, match.index).replace(/\r?\n+$/, "");
  const after = existing.slice(match.index + currentBlock.length).replace(/^\r?\n+/, "");
  const nextContent = before && after ? `${before}\n\n${after}` : before || after;
  fs.writeFileSync(fullPath, nextContent ? `${nextContent.trimEnd()}\n` : "", "utf8");
  return `${sym.warn}  Removed sevia pointer block from ${palette.fg(safePointer)}`;
}

function writeOwnershipMarker(skillDir, skillKey, fileHashes = null) {
  const markerPath = path.join(skillDir, OWNERSHIP_MARKER);
  assertNoSymlinkEscape(skillDir, markerPath);
  const files = fileHashes || collectDirectoryHashes(skillDir);
  const marker = {
    managed_by: "sevia",
    skill: skillKey,
    version: PKG.version,
    integrity_algorithm: INTEGRITY_ALGORITHM,
    line_ending_normalization: LINE_ENDING_NORMALIZATION,
    files,
  };
  fs.writeFileSync(markerPath, `${JSON.stringify(marker, null, 2)}\n`, "utf8");
}

function formatIntegrityDiff(res) {
  if (res.error) return sanitizeDisplayPath(res.error);
  const parts = [];
  if (res.modified?.length) parts.push(`modified: ${res.modified.slice(0, 3).map(sanitizeDisplayPath).join(", ")}`);
  if (res.missing?.length) parts.push(`missing: ${res.missing.slice(0, 3).map(sanitizeDisplayPath).join(", ")}`);
  if (res.unexpected?.length) parts.push(`unexpected: ${res.unexpected.slice(0, 3).map(sanitizeDisplayPath).join(", ")}`);
  return parts.join("; ") || "integrity mismatch";
}

function isVerifiedForLifecycle(integrity) {
  return Boolean(
    integrity && (integrity.status === "verified" || integrity.status === "verified_previous_release")
  );
}

function formatIntegrityReason(res) {
  if (!res) return "integrity verification failed";
  if (res.status === "version_mismatch") {
    const inst = sanitizeDisplayPath(res.installed_version || "unknown");
    const exp = sanitizeDisplayPath(res.expected_version || PKG.version);
    return `installed v${inst} != CLI v${exp} (does not match published v${inst} release)`;
  }
  if (res.status === "untracked") {
    if (res.reason === "legacy_marker_no_hashes") {
      if (res.installed_version) {
        const inst = sanitizeDisplayPath(res.installed_version);
        return `installed v${inst} does not match published release (modified or extra files)`;
      }
      return "legacy/unverified marker without SHA-256 hashes";
    }
    if (res.reason === "legacy_release_modified_or_unknown") {
      const inst = sanitizeDisplayPath(res.installed_version || "unknown");
      return `legacy v${inst} does not match published release (modified or extra files)`;
    }
    if (res.reason === "legacy_unverified_contents") {
      return "does not match any published sevia release (modified or extra files)";
    }
    return "missing verified .sevia.json SHA-256 manifest";
  }
  const diff = formatIntegrityDiff(res);
  if (diff && diff !== "integrity mismatch") return diff;
  if (res.reason) return sanitizeDisplayPath(res.reason);
  return "integrity mismatch";
}

function executeAction({ dir, skillKeys, target, customDir, isGlobal, update, uninstall, force = false, yes = false, appendPointer, palette }) {
  const sym = getSymbols(palette);
  if (force && customDir && !yes && (!process.stdin.isTTY || !process.stdout.isTTY)) {
    throw new Error(
      "Refusing non-interactive --force --custom-dir without explicit --yes confirmation."
    );
  }
  const destinations = customDir
    ? (() => {
        const resolvedCustom = path.resolve(dir, expandHome(customDir));
        const customGuardBase = isPathWithin(path.resolve(dir), resolvedCustom) ? path.resolve(dir) : resolvedCustom;
        return [{ label: "custom", root: resolvedCustom, guardBase: customGuardBase, relRoot: null, pointer: null }];
      })()
    : resolveTargets(target).map((key) => {
        const root = isGlobal ? TARGETS[key].globalDir() : path.join(dir, TARGETS[key].rel);
        const guardBase = isGlobal
          ? process.platform === "win32" && process.env.APPDATA && isPathWithin(process.env.APPDATA, root)
            ? path.resolve(process.env.APPDATA)
            : path.resolve(os.homedir())
          : path.resolve(dir);
        return {
          label: key,
          root,
          guardBase,
          relRoot: isGlobal ? null : TARGETS[key].rel,
          pointer: isGlobal ? null : resolvePointerFile(dir, key),
        };
      });

  const summaryLines = [];
  const removedPointers = new Set();
  let skippedCount = 0;
  for (const destInfo of destinations) {
    assertSafeRootAncestors(destInfo.root, destInfo.guardBase);
    assertNotSymlink(destInfo.root);
    assertNoSymlinkEscape(destInfo.guardBase, destInfo.root);
    for (const skillKey of skillKeys) {
      const src = path.join(SKILLS_ROOT, skillKey);
      const dest = path.join(destInfo.root, skillKey);
      const safeDest = sanitizeDisplayPath(dest);
      const legacyKey = LEGACY_NAME_FOR_SKILL[skillKey];
      const legacyDir = legacyKey ? path.join(destInfo.root, legacyKey) : null;
      const safeLegacy = legacyDir ? sanitizeDisplayPath(legacyDir) : null;
      assertNoSymlinkEscape(destInfo.guardBase, dest);
      if (legacyDir) assertNoSymlinkEscape(destInfo.guardBase, legacyDir);
      if (uninstall) {
        let removedAny = false;
        let keptAny = false;
        let destStat = null;
        try {
          destStat = fs.lstatSync(dest);
        } catch (err) {
          if (!err || err.code !== "ENOENT") throw err;
        }
        if (destStat) {
          if (!destStat.isDirectory()) {
            if (!force) {
              summaryLines.push(
                `${sym.warn}  Skipped ${palette.fg(skillKey)} ${palette.muted(`(${safeDest} is not a regular skill directory; pass --force to remove)`)}`
              );
              keptAny = true;
              skippedCount++;
            } else {
              fs.rmSync(dest, { recursive: true, force: true });
              summaryLines.push(`${sym.warn}  Removed ${palette.fg(skillKey)} ${palette.muted(`(${safeDest})`)}`);
              removedAny = true;
            }
          } else {
            const skillMdPath = path.join(dest, "SKILL.md");
            const markerPath = path.join(dest, OWNERSHIP_MARKER);
            assertNoSymlinkEscape(destInfo.guardBase, skillMdPath);
            assertNoSymlinkEscape(destInfo.guardBase, markerPath);
            if (!fs.existsSync(skillMdPath) && !fs.existsSync(markerPath)) {
              summaryLines.push(
                `${sym.warn}  Skipped ${palette.fg(skillKey)} ${palette.muted(`(no SKILL.md found in ${safeDest}; pass --force to remove)`)}`
              );
              keptAny = true;
              skippedCount++;
            } else if (!force) {
              const integrity = verifyInstalledSkillIntegrity(dest, skillKey, { pkgRoot: PKG_ROOT, pkgVersion: PKG.version });
              if (!isVerifiedForLifecycle(integrity)) {
                summaryLines.push(
                  `${sym.warn}  Skipped ${palette.fg(skillKey)} ${palette.muted(`(${safeDest} failed integrity verification: ${formatIntegrityReason(integrity)}; pass --force to remove (deletes local edits))`)}`
                );
                keptAny = true;
                skippedCount++;
              } else {
                const verNote =
                  integrity.status === "verified_previous_release" && integrity.matched_release
                    ? `verified v${sanitizeDisplayPath(integrity.matched_release)}, `
                    : "";
                fs.rmSync(dest, { recursive: true, force: true });
                summaryLines.push(`${sym.warn}  Removed ${palette.fg(skillKey)} ${palette.muted(`(${verNote}${safeDest})`)}`);
                removedAny = true;
              }
            } else {
              fs.rmSync(dest, { recursive: true, force: true });
              summaryLines.push(`${sym.warn}  Removed ${palette.fg(skillKey)} ${palette.muted(`(${safeDest})`)}`);
              removedAny = true;
            }
          }
        }
        if (legacyDir && fs.existsSync(legacyDir) && fs.existsSync(path.join(legacyDir, "SKILL.md")) && isSeviaOwned(legacyDir)) {
          if (force) {
            fs.rmSync(legacyDir, { recursive: true, force: true });
            summaryLines.push(`${sym.warn}  Removed legacy ${palette.fg(legacyKey)} ${palette.muted(`(${safeLegacy})`)}`);
            removedAny = true;
          } else {
            const legInt = verifyLegacySkillIntegrity(legacyDir, legacyKey, { pkgRoot: PKG_ROOT });
            if (isVerifiedForLifecycle(legInt)) {
              const verNote = legInt.matched_release ? `verified v${sanitizeDisplayPath(legInt.matched_release)}, ` : "";
              fs.rmSync(legacyDir, { recursive: true, force: true });
              summaryLines.push(`${sym.warn}  Removed legacy ${palette.fg(legacyKey)} ${palette.muted(`(${verNote}${safeLegacy})`)}`);
              removedAny = true;
            } else {
              summaryLines.push(
                `${sym.warn}  Skipped legacy ${palette.fg(legacyKey)} ${palette.muted(`(${safeLegacy} failed integrity verification: ${formatIntegrityReason(legInt)}; pass --force to remove (deletes local edits))`)}`
              );
              keptAny = true;
              skippedCount++;
            }
          }
        }
        if (removedAny && destInfo.pointer) {
          removedPointers.add(destInfo.pointer);
        }
        if (!keptAny && !removedAny) {
          summaryLines.push(`${sym.done}  Not found ${palette.muted(`${skillKey} (${safeDest})`)}`);
        }
        continue;
      }
      if (!fs.existsSync(src)) {
        throw new Error(`Skill source folder not found: ${sanitizeDisplayPath(src)}`);
      }
      const existed = fs.existsSync(dest);
      if (existed && !update) {
        summaryLines.push(`${sym.done}  Exists ${palette.muted(`${skillKey} (pass --update to overwrite)`)}`);
        continue;
      }
      let priorVersion = null;
      if (existed && update && !force) {
        const integrity = verifyInstalledSkillIntegrity(dest, skillKey, { pkgRoot: PKG_ROOT, pkgVersion: PKG.version });
        if (!isVerifiedForLifecycle(integrity)) {
          summaryLines.push(
            `${sym.warn}  Skipped ${palette.fg(skillKey)} ${palette.muted(`(${safeDest} failed integrity verification: ${formatIntegrityReason(integrity)}; pass --force to overwrite (overwrites local edits))`)}`
          );
          skippedCount++;
          continue;
        }
        if (integrity.status === "verified_previous_release" && integrity.matched_release) {
          priorVersion = sanitizeDisplayPath(integrity.matched_release);
        }
      }
      const srcHashes = collectDirectoryHashes(src);
      const destHashes = copyDir(src, dest, existed && update, destInfo.guardBase, srcHashes);
      writeOwnershipMarker(dest, skillKey, destHashes);
      const verb = existed ? "Updated" : "Installed";
      const upgradeNote = priorVersion ? ` (v${priorVersion} -> v${PKG.version})` : "";
      summaryLines.push(`${sym.ok}  ${verb} ${palette.fg(skillKey)}${palette.muted(`${upgradeNote} -> ${safeDest}`)}`);
      if (legacyDir && fs.existsSync(legacyDir) && isSeviaOwned(legacyDir)) {
        if (force) {
          fs.rmSync(legacyDir, { recursive: true, force: true });
          summaryLines.push(
            `${sym.ok}  Migrated legacy ${palette.fg(legacyKey)} ${palette.muted(`-> ${skillKey} (removed ${safeLegacy})`)}`
          );
        } else {
          const legInt = verifyLegacySkillIntegrity(legacyDir, legacyKey, { pkgRoot: PKG_ROOT });
          if (isVerifiedForLifecycle(legInt)) {
            const verNote = legInt.matched_release ? `verified v${sanitizeDisplayPath(legInt.matched_release)}, ` : "";
            fs.rmSync(legacyDir, { recursive: true, force: true });
            summaryLines.push(
              `${sym.ok}  Migrated legacy ${palette.fg(legacyKey)} ${palette.muted(`-> ${skillKey} (${verNote}removed ${safeLegacy})`)}`
            );
          } else {
            summaryLines.push(
              `${sym.warn}  Legacy ${palette.fg(legacyKey)} ${palette.muted(`left intact at ${safeLegacy} (${formatIntegrityReason(legInt)}; pass --force to remove during migration (deletes local edits))`)}`
            );
            skippedCount++;
          }
        }
      }
    }
  }

  if (uninstall && !isGlobal) {
    const uniquePointers = [...new Set(destinations.map((d) => d.pointer).filter(Boolean))];
    for (const pointerFile of uniquePointers) {
      const sharingTargets = Object.keys(TARGETS).filter((tk) => resolvePointerFile(dir, tk) === pointerFile);
      const isSkillPresentInTarget = (tk, sk) => {
        const root = path.join(dir, TARGETS[tk].rel);
        try {
          fs.lstatSync(path.join(root, sk));
          return true;
        } catch {
          // check legacy dir presence too
        }
        const leg = LEGACY_NAME_FOR_SKILL[sk];
        if (leg) {
          try {
            fs.lstatSync(path.join(root, leg));
            return true;
          } catch {
            // absent
          }
        }
        return false;
      };
      const removableSkills = skillKeys.filter((sk) => !sharingTargets.some((tk) => isSkillPresentInTarget(tk, sk)));
      if (removableSkills.length === 0 && !removedPointers.has(pointerFile)) continue;
      const activeRelRoots = [
        ...new Set(
          sharingTargets
            .filter((tk) => KNOWN_SKILL_ORDER.some((sk) => isSkillPresentInTarget(tk, sk)))
            .map((tk) => TARGETS[tk].rel)
        ),
      ];
      const relRoot = activeRelRoots.length === 1 ? activeRelRoots[0] : null;
      const note = cleanupPointerOnUninstall(dir, pointerFile, removableSkills, relRoot, palette);
      if (note) summaryLines.push(note);
    }
  }

  if (appendPointer && !uninstall && !isGlobal && destinations.length === 1 && destinations[0].pointer) {
    summaryLines.push(appendPointerIfMissing(dir, destinations[0].pointer, skillKeys, destinations[0].relRoot, palette));
  }

  return { summaryLines, skippedCount };
}

function printGuardHelp() {
  console.error(
    [
      "Usage:",
      "  npx sevia inventory [targetDir] [--platform auto|web|mobile|desktop|cloud|data|all] [--format json|sarif] [--output <file>] [--max-entries <N>] [--max-red-flags <N>] [--max-files <N>] [--compact] [--include-tests] [--fail-on-red-flags]",
      "  npx sevia validate <findings.json> [--platform auto|web|mobile|desktop|cloud|data] --root <dir> [--require-snippet] [--allow-unverified-locations]",
      "  npx sevia self-test [--platform auto|web|mobile|desktop|cloud|data|all]",
    ].join("\n")
  );
}

function parseGuardInvocation(rawArgs) {
  const subcommand = rawArgs[0];
  let platform = "auto";
  let format = "json";
  let outputPath = null;
  const rest = [];
  for (let i = 1; i < rawArgs.length; i++) {
    const arg = rawArgs[i];
    if (arg === "--platform") {
      const val = rawArgs[++i];
      if (!val || val.startsWith("-")) {
        console.error("Missing value for --platform (expected auto|web|mobile|desktop|cloud|data|all).");
        process.exit(1);
      }
      platform = val.toLowerCase();
    } else if (arg.startsWith("--platform=")) {
      platform = arg.slice("--platform=".length).toLowerCase();
    } else if (arg === "--format") {
      const val = rawArgs[++i];
      if (!val || val.startsWith("-")) {
        console.error("Missing value for --format (expected json|sarif).");
        process.exit(1);
      }
      format = val.toLowerCase();
    } else if (arg.startsWith("--format=")) {
      format = arg.slice("--format=".length).toLowerCase();
    } else if (arg === "--output" || arg === "-o") {
      const val = rawArgs[++i];
      if (!val || !val.trim() || val.startsWith("-")) {
        console.error(`Missing value for ${arg} (expected file path).`);
        process.exit(1);
      }
      outputPath = val;
    } else if (arg.startsWith("--output=")) {
      outputPath = arg.slice("--output=".length);
      if (!outputPath || !outputPath.trim()) {
        console.error("Missing value for --output (expected file path).");
        process.exit(1);
      }
    } else {
      rest.push(arg);
    }
  }
  if (!VALID_PLATFORMS.has(platform)) {
    console.error(`Invalid --platform "${sanitizeDisplayPath(platform)}". Allowed: auto, web, mobile, desktop, cloud, data, all.`);
    process.exit(1);
  }
  if (!VALID_FORMATS.has(format)) {
    console.error(`Invalid --format "${sanitizeDisplayPath(format)}". Allowed: json, sarif.`);
    process.exit(1);
  }
  if (subcommand !== "inventory" && (format !== "json" || outputPath !== null)) {
    console.error('--format and --output are supported only for the "inventory" subcommand.');
    process.exit(1);
  }
  return { subcommand, platform, format, outputPath, rest };
}

function writeSafeOutputFile(outputPath, content) {
  const resolved = path.resolve(expandHome(outputPath));
  const cwd = path.resolve(process.cwd());
  const tmpRoot = path.resolve(os.tmpdir());
  const homeRoot = path.resolve(os.homedir());
  let walkBase = path.parse(resolved).root;
  if (isPathWithin(cwd, resolved)) walkBase = cwd;
  else if (isPathWithin(tmpRoot, resolved)) walkBase = tmpRoot;
  else if (isPathWithin(homeRoot, resolved)) walkBase = homeRoot;

  // Reject any symlinked ancestor directory between walkBase and target (skipping macOS /var, /tmp, /etc system links)
  const relFromBase = path.relative(walkBase, resolved);
  const segs = relFromBase ? relFromBase.split(path.sep).filter(Boolean) : [];
  let cur = walkBase;
  for (const seg of segs) {
    cur = path.join(cur, seg);
    if (process.platform === "darwin" && /^\/(?:var|tmp|etc)$/.test(cur)) continue;
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === "ENOENT") break;
      throw err;
    }
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to write through symbolic link: ${sanitizeDisplayPath(cur)}`);
    }
  }

  // Also check the deepest existing ancestor of the parent directory directly
  let probe = path.dirname(resolved);
  while (probe) {
    if (process.platform === "darwin" && /^\/(?:var|tmp|etc)$/.test(probe)) break;
    try {
      const pst = fs.lstatSync(probe);
      if (pst.isSymbolicLink()) {
        throw new Error(`Refusing to write through symbolic link: ${sanitizeDisplayPath(probe)}`);
      }
      break;
    } catch (err) {
      if (err && err.code === "ENOENT") {
        const parent = path.dirname(probe);
        if (parent === probe) break;
        probe = parent;
        continue;
      }
      throw err;
    }
  }

  // Inspect the target path itself with lstatSync (catches dangling symlinks where existsSync returns false)
  try {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing to write to symbolic link: ${sanitizeDisplayPath(resolved)}`);
    }
    if (st.isDirectory()) {
      throw new Error(`Output path is a directory, expected a file: ${sanitizeDisplayPath(resolved)}`);
    }
  } catch (err) {
    if (!err || err.code !== "ENOENT") throw err;
  }

  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, "utf8");
  return resolved;
}

function scanPlatformsInRoot(root, { includeTests = false } = {}) {
  const found = { web: false, mobile: false, desktop: false, cloud: false, data: false };
  const dirsByPlatform = {
    web: new Set(),
    mobile: new Set(),
    desktop: new Set(),
    cloud: new Set(),
    data: new Set(),
  };
  let hasNonMacosXcodeProj = false;
  let nonMacosXcodeDir = ".";
  let hasMacosPlist = false;
  let hasIosPlist = false;
  let hasRootIosLock = false;
  let hasNonIosEntitlements = false;
  let nonIosEntitlementsDir = ".";

  const mark = (platform, relPath) => {
    found[platform] = true;
    const rawDir = relPath ? path.posix.dirname(relPath) : ".";
    dirsByPlatform[platform].add(sanitizeDisplayPath(rawDir === "" ? "." : rawDir));
  };

  function scan(dir, depth) {
    if (depth > 6) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    const isProjectRoot = dir === root || entries.some((e) => isDetectManifestEntry(e));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory() && DETECT_IGNORE_DIRS.has(entry.name)) continue;
      if (entry.isDirectory() && isProjectRoot && DETECT_BUILD_OUTPUT_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      const rel = path.relative(root, full).split(path.sep).join("/");
      const inMacosDir = MACOS_PATH_RE.test(rel);
      if (entry.isDirectory()) {
        if (INSTALLED_SKILLS_DIR_RE.test(rel)) continue;
        if (!includeTests && (DETECT_TEST_DIR_RE.test(rel) || DETECT_EXAMPLE_DIR_RE.test(rel))) continue;
        if (entry.name === "src-tauri" || entry.name === "flatpak" || entry.name === "macos") mark("desktop", `${rel}/_`);
        if (entry.name === "supabase") mark("web", `${rel}/_`);
        if (entry.name === "migrations" || entry.name === "prisma") mark("data", `${rel}/_`);
        if (
          entry.name === "android" ||
          entry.name === "ios" ||
          entry.name === "androidMain" ||
          entry.name === "iosMain" ||
          (entry.name === "apple" && /(?:^|\/)gen\/apple$/i.test(rel))
        ) {
          mark("mobile", `${rel}/_`);
        }
        if ((entry.name.endsWith(".xcodeproj") || entry.name.endsWith(".xcworkspace")) && !inMacosDir) {
          let xcodeIsMacosOnly = false;
          if (entry.name.endsWith(".xcodeproj")) {
            const pbx = readSmallRegularFile(path.join(full, "project.pbxproj"));
            if (pbx && /\bSDKROOT\s*=\s*macosx\b/.test(pbx) && !/\bSDKROOT\s*=\s*iphoneos\b/.test(pbx)) {
              xcodeIsMacosOnly = true;
              mark("desktop", `${rel}/_`);
            }
          }
          if (!xcodeIsMacosOnly) {
            hasNonMacosXcodeProj = true;
            nonMacosXcodeDir = rel;
          }
        }
        scan(full, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;
      const name = entry.name;
      if (!includeTests && DETECT_TEST_FILE_RE.test(name)) continue;
      const inIos = IOS_PATH_RE.test(rel);
      const inMacos = inMacosDir;
      const inTauriNonApple = /(?:^|\/)src-tauri\//i.test(rel) && !/(?:^|\/)gen\/apple\//i.test(rel);
      if (
        name === "AndroidManifest.xml" ||
        name === "network_security_config.xml" ||
        name === "pubspec.yaml" ||
        name === "eas.json" ||
        /^capacitor\.config\.(?:ts|js|mjs|cjs|mts|cts|json)$/i.test(name)
      ) {
        mark("mobile", rel);
      }
      if (/^build\.gradle(?:\.kts)?$/i.test(name) || name === "libs.versions.toml") {
        const rawGradle = readSmallRegularFile(full);
        if (rawGradle) {
          const isKmpGradle =
            /\bkotlin\s*\(\s*["']multiplatform["']\s*\)|org\.jetbrains\.kotlin\.multiplatform|kotlin\.multiplatform|com\.android\.kotlin\.multiplatform\.library|\balias\s*\(\s*libs\.plugins\.[A-Za-z0-9_.]*kotlinMultiplatform\b/i.test(
              rawGradle
            );
          const isAndroidGradle =
            /\bcom\.android\.(?:application|library|dynamic-feature|test)\b|\balias\s*\(\s*libs\.plugins\.[A-Za-z0-9_.]*android(?:Application|Library)\b/i.test(
              rawGradle
            );
          if (isKmpGradle || isAndroidGradle) {
            mark("mobile", rel);
          }
          if (JVM_DESKTOP_MANIFEST_RE.test(rawGradle)) {
            mark("desktop", rel);
          }
          if (
            name !== "libs.versions.toml" &&
            (/\b(?:org\.springframework|spring-boot|io\.quarkus|io\.micronaut|jakarta\.servlet|javax\.servlet|org\.apache\.tomcat|org\.eclipse\.jetty|io\.ktor|io\.javalin|io\.vertx)\b/.test(
              rawGradle
            ) ||
              (!isAndroidGradle &&
                !isKmpGradle &&
                /\b(?:id\s*\(\s*["']java(?:-library)?["']\s*\)|apply\s+plugin:\s*['"]java(?:-library)?['"])/.test(rawGradle)))
          ) {
            mark("web", rel);
          }
        }
      }
      if ((name === "PrivacyInfo.xcprivacy" || name === "Podfile") && !inMacos) {
        hasRootIosLock = true;
        mark("mobile", rel);
      }
      if (name === "Package.swift") {
        const rawSwiftPkg = readSmallRegularFile(full);
        if (rawSwiftPkg) {
          const isIosPkg = /\.iOS\s*\(|\bUIKit\b/.test(rawSwiftPkg);
          const isMacosPkg = /\.macOS\s*\(|\bAppKit\b/.test(rawSwiftPkg);
          if (isIosPkg) mark("mobile", rel);
          if (isMacosPkg && !isIosPkg) mark("desktop", rel);
        }
      }
      if (INFO_PLIST_RE.test(name) && !inTauriNonApple) {
        if (inMacos) {
          hasMacosPlist = true;
          mark("desktop", rel);
        } else if (inIos) {
          hasIosPlist = true;
          mark("mobile", rel);
        } else {
          const rawPlist = readSmallRegularFile(full);
          if (rawPlist && MACOS_PLIST_CONTENT_RE.test(rawPlist) && !IOS_PLIST_CONTENT_RE.test(rawPlist)) {
            hasMacosPlist = true;
            mark("desktop", rel);
          } else {
            hasIosPlist = true;
            mark("mobile", rel);
          }
        }
      }
      if (/^app\.config\.(?:js|ts|mjs|cjs|mts|cts)$/i.test(name)) {
        const rawCfg = readSmallRegularFile(full);
        if (rawCfg && /\b(?:expo|ExpoConfig|ConfigContext|react-native|eas)\b/i.test(rawCfg)) {
          mark("mobile", rel);
        }
      }
      if (name.endsWith(".entitlements") && !inIos) {
        if (inMacos) mark("desktop", rel);
        else {
          hasNonIosEntitlements = true;
          nonIosEntitlementsDir = rel;
        }
      }
      if (name.endsWith(".manifest")) {
        const rawManifest = readSmallRegularFile(full);
        if (rawManifest && WIN_MANIFEST_CONTENT_RE.test(rawManifest)) mark("desktop", rel);
      }
      if (name.endsWith(".csproj")) {
        const rawCsproj = readSmallRegularFile(full);
        if (rawCsproj && CSPROJ_DESKTOP_RE.test(rawCsproj)) mark("desktop", rel);
      }
      if (name === "CMakeLists.txt") {
        const rawCmake = readSmallRegularFile(full);
        if (rawCmake && QT_CMAKE_RE.test(rawCmake)) mark("desktop", rel);
      }
      if (name.endsWith(".pro")) {
        const rawPro = readSmallRegularFile(full);
        if (rawPro && QT_PRO_RE.test(rawPro)) mark("desktop", rel);
      }
      if (
        TAURI_CONF_RE.test(name) ||
        MCP_DESKTOP_CONFIG_RE.test(name) ||
        name === "snapcraft.yaml" ||
        name === "wails.json" ||
        name === "neutralino.config.json" ||
        name.startsWith("forge.config.") ||
        name.startsWith("electron-builder.") ||
        name.endsWith(".policy") ||
        name.endsWith(".desktop") ||
        name.endsWith(".wixproj") ||
        name.endsWith(".nsi") ||
        name.endsWith(".qml") ||
        /(?:^|\/)(?:windows|linux)\/CMakeLists\.txt$/i.test(rel) ||
        /(?:^|\/)flatpak\/.+\.(?:json|ya?ml)$|(?:^|\/)flatpak[^/]*\.(?:json|ya?ml)$/i.test(rel)
      ) {
        mark("desktop", rel);
      }
      if (
        name.endsWith(".tf") ||
        name.endsWith(".tofu") ||
        name.endsWith(".tfvars") ||
        /\.(?:tf|tofu)\.json$/i.test(name) ||
        /\.tfstate(?:\.backup)?$/i.test(name) ||
        name.endsWith(".bicep") ||
        name.endsWith(".bicepparam") ||
        name === "terragrunt.hcl" ||
        name === ".terraform.lock.hcl" ||
        name === "Chart.yaml" ||
        name === "kustomization.yaml" ||
        name === "kustomization.yml" ||
        /^helmfile\.ya?ml$/i.test(name) ||
        name === "Pulumi.yaml" ||
        name === "Pulumi.yml" ||
        name === "cdk.json" ||
        name === "serverless.yml" ||
        name === "serverless.yaml" ||
        name === "samconfig.toml" ||
        name === ".gitlab-ci.yml" ||
        name === ".gitlab-ci.yaml" ||
        /(?:^|\/)\.gitlab\/ci\/[^/]+\.ya?ml$/i.test(rel) ||
        /^(?:cloudbuild|buildspec|azure-pipelines)\.ya?ml$/i.test(name) ||
        DOCKERFILE_NAME_RE.test(name) ||
        COMPOSE_FILE_RE.test(name) ||
        /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(rel)
      ) {
        mark("cloud", rel);
      }
      if (!found.desktop && REVERSE_DNS_FLATPAK_RE.test(name)) {
        const rawFlatpak = readSmallRegularFile(full);
        if (rawFlatpak && FLATPAK_ID_KEY_RE.test(rawFlatpak) && FLATPAK_FINISH_ARGS_RE.test(rawFlatpak)) {
          mark("desktop", rel);
        }
      }
      if (!found.desktop && name === "go.mod") {
        const rawGoMod = readSmallRegularFile(full);
        if (rawGoMod && /\bgithub\.com\/wailsapp\/wails(?:\/v[23])?\b/.test(rawGoMod)) {
          mark("desktop", rel);
        }
      }
      if (name === "pyproject.toml" || /^requirements.*\.txt$/i.test(name)) {
        const rawPy = readSmallRegularFile(full);
        if (rawPy) {
          if (!found.desktop && PY_DESKTOP_MANIFEST_RE.test(rawPy)) {
            mark("desktop", rel);
          }
          if (!found.data && DATA_PY_MANIFEST_RE.test(rawPy)) {
            mark("data", rel);
          }
        }
      }
      if (!found.desktop && name.endsWith(".spec")) {
        const rawSpec = readSmallRegularFile(full);
        if (rawSpec && /\bAnalysis\s*\(/.test(rawSpec) && /\b(?:EXE|PYZ)\s*\(/.test(rawSpec)) {
          mark("desktop", rel);
        }
      }
      if (!found.desktop && name === "pom.xml") {
        const rawPom = readSmallRegularFile(full);
        if (rawPom && JVM_DESKTOP_MANIFEST_RE.test(rawPom)) {
          mark("desktop", rel);
        }
      }
      if (
        !found.desktop &&
        (COMPOSE_FILE_RE.test(name) ||
          name.endsWith(".service") ||
          (name.startsWith(".env") && !ENV_TEMPLATE_FILE_RE.test(name)) ||
          ((name.endsWith(".sh") || name.endsWith(".bash")) && (includeTests || !DETECT_TEST_DIR_RE.test(rel))))
      ) {
        const rawOllama = readSmallRegularFile(full);
        if (rawOllama && OLLAMA_DESKTOP_CONTENT_RE.test(rawOllama)) {
          mark("desktop", rel);
        }
      }
      if (name.endsWith(".yml") || name.endsWith(".yaml")) {
        if (!found.cloud || !found.data) {
          const rawYaml = readSmallRegularFile(full);
          if (rawYaml) {
            if (!found.cloud && (isCloudK8sYamlContent(rawYaml) || CFN_CONTENT_RE.test(rawYaml))) {
              mark("cloud", rel);
            }
            if (!found.data && DATA_YAML_OR_PROPS_CONTENT_RE.test(rawYaml)) {
              mark("data", rel);
            }
          }
        }
      }
      if (!found.data && name.endsWith(".properties")) {
        const rawProps = readSmallRegularFile(full);
        if (rawProps && DATA_YAML_OR_PROPS_CONTENT_RE.test(rawProps)) {
          mark("data", rel);
        }
      }
      if (!found.data && /^users[^/]*\.xml$/i.test(name)) {
        const rawXml = readSmallRegularFile(full);
        if (rawXml && /<(?:clickhouse|yandex)>/i.test(rawXml)) {
          mark("data", rel);
        }
      }
      if (!found.data && name === "advanced.config") {
        const rawAdv = readSmallRegularFile(full);
        if (rawAdv && /\bloopback_users\b/i.test(rawAdv)) {
          mark("data", rel);
        }
      }
      if (name.endsWith(".json") && !found.cloud) {
        const rawJson = readSmallRegularFile(full);
        if (rawJson && (CFN_CONTENT_RE.test(rawJson) || ARM_CONTENT_RE.test(rawJson))) {
          mark("cloud", rel);
        }
      }
      if (
        /^pg_hba[^/]*\.conf$/i.test(name) ||
        /^postgres(?:ql)?[^/]*\.conf$/i.test(name) ||
        /^pg_service[^/]*\.conf$/i.test(name) ||
        /^pgbouncer[^/]*\.ini$/i.test(name) ||
        /^(?:my|mysql|mysqld|mariadb|proxysql)[^/]*\.(?:cnf|ini|conf)$/i.test(name) ||
        /^(?:redis|valkey)[^/]*\.conf$/i.test(name) ||
        /^rabbitmq[^/]*\.(?:conf|config)$/i.test(name) ||
        /^mongod[^/]*\.(?:conf|ya?ml)$/i.test(name) ||
        /^(?:elasticsearch|opensearch)[^/]*\.ya?ml$/i.test(name) ||
        /^drizzle\.config\.(?:ts|js|mjs|cjs|mts|cts)$/i.test(name) ||
        /^prisma\.config\.(?:ts|js|mjs|cjs|mts|cts)$/i.test(name) ||
        /^ormconfig\.(?:json|js|ts|mjs|cjs)$/i.test(name) ||
        /^liquibase\.ya?ml$/i.test(name) ||
        /^db\.changelog[^/]*\.ya?ml$/i.test(name) ||
        name === "schema.prisma" ||
        name === "alembic.ini" ||
        name === "flyway.conf" ||
        name === "flyway.toml" ||
        name === "liquibase.properties" ||
        name === ".sequelizerc" ||
        name === "hibernate.cfg.xml" ||
        name === "airflow.cfg" ||
        name === "dbt_project.yml" ||
        name === "dbt_project.yaml" ||
        name.endsWith(".acl") ||
        (name.endsWith(".sql") && (includeTests || !DETECT_TEST_DIR_RE.test(rel)))
      ) {
        mark("data", rel);
      }
      if (
        name.startsWith("next.config.") ||
        /^(?:vite|astro|nuxt|svelte|nitro|react-router|vinxi|qwik)\.config\./.test(name) ||
        name === "firebase.json" ||
        name === "firestore.rules" ||
        name === "storage.rules" ||
        name === "pyproject.toml" ||
        name === "setup.py" ||
        /^requirements.*\.txt$/i.test(name) ||
        name === "go.mod" ||
        name === "composer.json" ||
        name === "pom.xml" ||
        (name.endsWith(".astro") && (includeTests || !DETECT_TEST_DIR_RE.test(rel))) ||
        (DETECT_BACKEND_SOURCE_EXTS.has(path.extname(name).toLowerCase()) && (includeTests || !DETECT_TEST_DIR_RE.test(rel)))
      ) {
        mark("web", rel);
      }
      if (name === "Cargo.toml" && !/(?:^|\/)src-tauri\//i.test(rel)) {
        try {
          const rawCargo = readSmallRegularFile(full);
          if (rawCargo) {
            const info = classifyCargoToml(rawCargo);
            if (info.hasDesktopGui) mark("desktop", rel);
            if (info.hasWebBackend) mark("web", rel);
            if (info.hasMobileFfi) mark("mobile", rel);
            if (!info.hasDesktopGui && !info.hasWebBackend && !info.hasMobileFfi && !info.isVirtualWorkspace) {
              mark("web", rel);
            }
          }
        } catch {
          mark("web", rel);
        }
      }
      if (name === "app.json") {
        try {
          const rawApp = readSmallRegularFile(full);
          const parsed = rawApp ? JSON.parse(rawApp) : null;
          if (parsed && (parsed.expo || parsed.displayName)) mark("mobile", rel);
        } catch {
          // ignore malformed app.json
        }
      }
      if (name === "package.json") {
        try {
          const rawPkg = readSmallRegularFile(full);
          const pkg = rawPkg ? JSON.parse(rawPkg) : null;
          if (pkg) {
            const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
            const depKeys = Object.keys(deps);
            const isRnOrExpo = Boolean(deps.expo || deps["react-native"]);
            const isCapacitor = Boolean(
              deps["@capacitor/core"] || deps["@capacitor/android"] || deps["@capacitor/ios"]
            );
            const isDesktopPkg = Boolean(
              deps.electron ||
                deps["@electron/fuses"] ||
                deps["@electron-forge/cli"] ||
                deps["electron-builder"] ||
                deps["electron-updater"] ||
                depKeys.some((k) => k.startsWith("@tauri-apps/"))
            );
            const isCloudPkg = Boolean(
              deps["aws-cdk-lib"] ||
                deps.cdktf ||
                depKeys.some((k) => k.startsWith("@aws-cdk/") || k.startsWith("@pulumi/"))
            );
            const isDataPkg = DATA_NODE_PKG_DEPS.some((k) => Boolean(deps[k]));
            if (isRnOrExpo || isCapacitor) mark("mobile", rel);
            if (isDesktopPkg) mark("desktop", rel);
            if (isCloudPkg) mark("cloud", rel);
            if (isDataPkg) mark("data", rel);
            const isExplicitWeb = Boolean(
              deps.next ||
                deps.vite ||
                deps.express ||
                deps.fastify ||
                deps.hono ||
                deps.h3 ||
                deps.nitropack ||
                deps.nitro ||
                deps.koa ||
                deps["@nestjs/core"] ||
                deps["react-dom"] ||
                (deps.react && !isRnOrExpo) ||
                deps.vue ||
                deps.svelte ||
                deps["@sveltejs/kit"] ||
                deps["react-router"] ||
                deps["@remix-run/node"] ||
                deps["@remix-run/react"] ||
                deps["@remix-run/cloudflare"] ||
                deps["@tanstack/react-start"] ||
                deps["@tanstack/solid-start"] ||
                deps["@tanstack/vue-start"] ||
                deps["@tanstack/start"] ||
                deps["@solidjs/start"] ||
                deps.vinxi ||
                deps["@builder.io/qwik"] ||
                deps["@builder.io/qwik-city"] ||
                deps["@qwik.dev/core"] ||
                deps["@qwik.dev/router"] ||
                deps.astro ||
                deps["@angular/core"] ||
                deps["solid-js"] ||
                deps.preact ||
                deps.nuxt ||
                deps.stripe ||
                deps["midtrans-client"] ||
                deps["xendit-node"] ||
                deps.firebase ||
                deps["firebase-admin"] ||
                depKeys.some((k) => k.startsWith("@supabase/"))
            );
            const isWorkspaceContainer =
              Boolean(pkg.workspaces || fs.existsSync(path.join(dir, "pnpm-workspace.yaml"))) &&
              !pkg.main &&
              !pkg.exports &&
              !pkg.bin &&
              Object.keys(pkg.dependencies || {}).length === 0;
            if (isExplicitWeb || (!isRnOrExpo && !isCapacitor && !isDesktopPkg && !isCloudPkg && !isWorkspaceContainer)) {
              mark("web", rel);
            }
          }
        } catch {
          mark("web", rel);
        }
      }
    }
  }

  scan(root, 0);
  if (hasNonMacosXcodeProj && !hasMacosPlist) mark("mobile", `${nonMacosXcodeDir}/_`);
  if (hasNonIosEntitlements && (hasMacosPlist || !(hasIosPlist || hasRootIosLock))) {
    mark("desktop", nonIosEntitlementsDir);
  }
  return {
    platforms: GUARD_ORDER.filter((p) => found[p]),
    dirsByPlatform,
  };
}

function detectTargetPlatformsWithDiagnostics(targetDir, { includeTests = false } = {}) {
  const root = path.resolve(targetDir || ".");
  const primary = scanPlatformsInRoot(root, { includeTests });
  if (includeTests) {
    return {
      platforms: primary.platforms.length > 0 ? primary.platforms : ["web"],
      excludedPlatforms: [],
      fellBackToExcluded: false,
    };
  }
  const all = scanPlatformsInRoot(root, { includeTests: true });
  const primarySet = new Set(primary.platforms);
  const excludedPlatforms = all.platforms
    .filter((p) => !primarySet.has(p))
    .map((p) => ({
      platform: p,
      directories: [...all.dirsByPlatform[p]].sort().slice(0, 10),
    }));

  if (primary.platforms.length === 0 && excludedPlatforms.length > 0) {
    return {
      platforms: excludedPlatforms.map((e) => e.platform),
      excludedPlatforms,
      fellBackToExcluded: true,
    };
  }
  return {
    platforms: primary.platforms.length > 0 ? primary.platforms : ["web"],
    excludedPlatforms,
    fellBackToExcluded: false,
  };
}

function extractInventoryTarget(rest) {
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "--max-entries" || arg === "--max-red-flags" || arg === "--max-files") {
      i++;
      continue;
    }
    if (!arg.startsWith("-")) return arg;
  }
  return ".";
}

function detectValidatePlatform(rest) {
  let findingsPath = null;
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "--root") {
      i++;
      continue;
    }
    if (!arg.startsWith("-")) {
      findingsPath = arg;
      break;
    }
  }
  if (!findingsPath) return "web";
  try {
    const rawFindings = readSmallRegularFile(path.resolve(findingsPath), MAX_FINDINGS_FILE_BYTES);
    const parsed = rawFindings ? JSON.parse(rawFindings.replace(/^\uFEFF/, "")) : null;
    const items = Array.isArray(parsed?.findings) ? parsed.findings : [];
    if (items.length === 0) return "web";
    const rules = items.map((f) => String(f?.rule || ""));
    if (rules.every((r) => r.startsWith("MOB-"))) return "mobile";
    if (rules.every((r) => r.startsWith("DSK-"))) return "desktop";
    if (rules.every((r) => r.startsWith("CLD-"))) return "cloud";
    if (rules.every((r) => r.startsWith("DAT-"))) return "data";
  } catch {
    // Let web guard surface standard JSON error message
  }
  return "web";
}

const CROSS_SKILL_PRECEDENCE = [
  { winner: "cloud", winnerPrefix: "CLD-04", loser: "web", loserRules: new Set(["SEC-31"]) },
  { winner: "cloud", winnerPrefix: "CLD-05", loser: "web", loserRules: new Set(["SEC-31"]) },
  { winner: "cloud", winnerPrefix: "CLD-06", loser: "web", loserRules: new Set(["SEC-32"]) },
  { winner: "cloud", winnerPrefix: "CLD-13", loser: "web", loserRules: new Set(["SEC-02"]) },
  { winner: "data", winnerPrefix: "DAT-02", loser: "web", loserRules: new Set(["SEC-08"]) },
  { winner: "data", winnerPrefix: "DAT-03", loser: "web", loserRules: new Set(["SEC-36"]) },
  { winner: "data", winnerPrefix: "DAT-04", loser: "web", loserRules: new Set(["SEC-36"]) },
  { winner: "desktop", winnerPrefix: "DSK-02", loser: "web", loserRules: new Set(["SEC-01"]) },
  { winner: "desktop", winnerPrefix: "DSK-07", loser: "web", loserRules: new Set(["SEC-08"]) },
  { winner: "desktop", winnerPrefix: "DSK-06", loser: "web", loserRules: new Set(["SEC-31"]) },
  { winner: "desktop", winnerPrefix: "DSK-12", loser: "web", loserRules: new Set(["SEC-31"]) },
  { winner: "desktop", winnerPrefix: "DSK-06", loser: "cloud", loserRules: new Set(["CLD-05"]) },
  { winner: "desktop", winnerPrefix: "DSK-02", loser: "mobile", loserRules: new Set(["MOB-11"]) },
  { winner: "desktop", winnerPrefix: "DSK-03", loser: "mobile", loserRules: new Set(["MOB-02"]) },
  { winner: "desktop", winnerPrefix: "DSK-07", loser: "mobile", loserRules: new Set(["MOB-03"]) },
  { winner: "desktop", winnerPrefix: "DSK-12", loser: "mobile", loserRules: new Set(["MOB-03"]) },
  { winner: "mobile", winnerPrefix: "MOB-01", loser: "web", loserRules: new Set(["SEC-35"]) },
  { winner: "mobile", winnerPrefix: "MOB-03", loser: "web", loserRules: new Set(["SEC-08", "SEC-31"]) },
];

function deduplicateCrossSkillRedFlags(results, activePlatforms) {
  const normLoc = (rf) => `${String(rf?.file || "").replace(/\\/g, "/")}:${rf?.line ?? ""}`;
  const byLoc = new Map();
  for (const p of activePlatforms) {
    const flags = Array.isArray(results[p]?.red_flags) ? results[p].red_flags : [];
    for (const rf of flags) {
      const key = normLoc(rf);
      if (!byLoc.has(key)) byLoc.set(key, []);
      byLoc.get(key).push({ platform: p, flag: rf });
    }
  }

  let supersededTotal = 0;
  const activeByPlatform = {};

  for (const p of activePlatforms) {
    const resObj = results[p];
    const flags = Array.isArray(resObj?.red_flags) ? resObj.red_flags : [];
    let platSuperseded = 0;
    for (const rf of flags) {
      const peers = byLoc.get(normLoc(rf)) || [];
      let winnerMatch = null;
      for (const spec of CROSS_SKILL_PRECEDENCE) {
        if (spec.loser !== p || !spec.loserRules.has(rf.rule)) continue;
        const found = peers.find(
          (peer) => peer.platform === spec.winner && String(peer.flag?.rule || "").startsWith(spec.winnerPrefix)
        );
        if (found) {
          winnerMatch = { platform: spec.winner, id: found.flag.id, rule: found.flag.rule };
          break;
        }
      }
      if (winnerMatch) {
        rf.superseded_by = winnerMatch;
        platSuperseded++;
        supersededTotal++;
      }
    }
    if (resObj && typeof resObj === "object") {
      resObj.superseded_red_flags = platSuperseded;
    }
    activeByPlatform[p] = Math.max(0, Number(resObj?.total_red_flags || 0) - platSuperseded);
  }

  return { supersededTotal, activeByPlatform };
}

function runGuardSubcommand(rawArgs) {
  const { subcommand, platform, format, outputPath, rest } = parseGuardInvocation(rawArgs);
  if (rest.includes("--help") || rest.includes("-h")) {
    printGuardHelp();
    process.exitCode = 0;
    return;
  }

  if (subcommand === "self-test") {
    if (platform !== "auto" && platform !== "all") {
      const res = spawnSync(process.execPath, [GUARD_SCRIPTS[platform], "self-test", ...rest], { stdio: "inherit" });
      process.exitCode = res.status ?? 1;
      return;
    }
    const platforms = {};
    let totalPassed = 0;
    for (const p of GUARD_ORDER) {
      const res = spawnSync(process.execPath, [GUARD_SCRIPTS[p], "self-test", ...rest], {
        encoding: "utf8",
        maxBuffer: GUARD_MAX_BUFFER,
      });
      if (res.error) {
        console.error(`Failed to run ${p} guard self-test: ${res.error.message}`);
        process.exitCode = 1;
        return;
      }
      if (res.status !== 0) {
        if (res.stdout) process.stdout.write(res.stdout);
        if (res.stderr) process.stderr.write(res.stderr);
        process.exitCode = res.status ?? 1;
        return;
      }
      const parsed = JSON.parse(res.stdout);
      platforms[p] = parsed;
      totalPassed += Number(parsed.tests_passed || 0);
    }
    console.log(JSON.stringify({ status: "ok", platforms, total_tests_passed: totalPassed }, null, 2));
    process.exitCode = 0;
    return;
  }

  if (subcommand === "validate") {
    if (platform === "all") {
      console.error('Invalid --platform "all" for validate. Allowed: auto, web, mobile, desktop, cloud, data.');
      process.exitCode = 1;
      return;
    }
    const targetPlatform = platform === "auto" ? detectValidatePlatform(rest) : platform;
    const res = spawnSync(process.execPath, [GUARD_SCRIPTS[targetPlatform], "validate", ...rest], { stdio: "inherit" });
    process.exitCode = res.status ?? 1;
    return;
  }

  // inventory
  const targetDir = extractInventoryTarget(rest);
  const includeTests = rest.includes("--include-tests");
  const compact = rest.includes("--compact");
  const autoDetect =
    platform === "auto"
      ? detectTargetPlatformsWithDiagnostics(targetDir, { includeTests })
      : null;
  const activePlatforms =
    platform === "all"
      ? GUARD_ORDER
      : platform === "auto"
        ? autoDetect.platforms
        : [platform];
  const excludedPlatformSignals = autoDetect ? autoDetect.excludedPlatforms : [];
  const fellBackToExcluded = autoDetect ? autoDetect.fellBackToExcluded : false;

  if (excludedPlatformSignals.length > 0) {
    const summary = excludedPlatformSignals
      .map((e) => `${e.platform} (${e.directories.join(", ")})`)
      .join("; ");
    if (fellBackToExcluded) {
      console.error(
        `Warning: --platform auto found no top-level platform signals; falling back to platform(s) detected only under test/fixture/example paths: ${summary}. Pass --include-tests to also scan red flags inside test/fixture files.`
      );
    } else {
      console.error(
        `Warning: --platform auto skipped platform(s) detected only under test/fixture/example paths: ${summary}. Pass --include-tests or --platform <name> to scan them.`
      );
    }
  }

  if (activePlatforms.length === 1 && format === "json" && !outputPath && excludedPlatformSignals.length === 0) {
    const res = spawnSync(process.execPath, [GUARD_SCRIPTS[activePlatforms[0]], "inventory", ...rest], {
      stdio: "inherit",
    });
    process.exitCode = res.status ?? 1;
    return;
  }

  const failOnRedFlags = rest.includes("--fail-on-red-flags");
  const childArgs = [];
  let explicitSarifMaxRedFlags = null;
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "--fail-on-red-flags") continue;
    if (format === "sarif" && (arg === "--max-red-flags" || arg.startsWith("--max-red-flags="))) {
      const rawVal = arg === "--max-red-flags" ? rest[++i] : arg.slice("--max-red-flags=".length);
      if (rawVal === undefined || !/^\d+$/.test(rawVal)) {
        console.error('Invalid value for --max-red-flags (expected non-negative integer).');
        process.exitCode = 1;
        return;
      }
      explicitSarifMaxRedFlags = Number.parseInt(rawVal, 10);
      continue;
    }
    childArgs.push(arg);
  }
  if (format === "sarif") {
    // Always fetch uncapped leads from guards so severity sorting & cross-skill dedup run before capping SARIF results
    childArgs.push("--max-red-flags", "0");
  }
  const sarifMaxResults =
    explicitSarifMaxRedFlags !== null && explicitSarifMaxRedFlags > 0
      ? Math.min(explicitSarifMaxRedFlags, GITHUB_MAX_RESULTS_PER_RUN)
      : GITHUB_MAX_RESULTS_PER_RUN;

  const emitInventoryPayload = (payload, activeRedFlagCount, fallbackPlatform) => {
    const serialized =
      format === "sarif"
        ? JSON.stringify(
            buildSarifLog(payload, {
              toolVersion: PKG.version,
              targetDir,
              fallbackPlatform,
              maxResults: sarifMaxResults,
            }),
            null,
            2
          )
        : compact
          ? JSON.stringify(payload)
          : JSON.stringify(payload, null, 2);
    if (outputPath) {
      try {
        const writtenPath = writeSafeOutputFile(outputPath, `${serialized}\n`);
        console.error(
          `Wrote ${format.toUpperCase()} report to ${sanitizeDisplayPath(writtenPath)} (${activeRedFlagCount} active red flag(s)).`
        );
      } catch (err) {
        console.error(sanitizeDisplayPath(err.message || String(err)));
        process.exitCode = 1;
        return;
      }
    } else {
      console.log(serialized);
    }
    process.exitCode = failOnRedFlags && activeRedFlagCount > 0 ? 2 : 0;
  };

  if (activePlatforms.length === 1) {
    const p = activePlatforms[0];
    const res = spawnSync(process.execPath, [GUARD_SCRIPTS[p], "inventory", ...childArgs], {
      encoding: "utf8",
      maxBuffer: GUARD_MAX_BUFFER,
    });
    if (res.error) {
      console.error(`Failed to run ${p} guard inventory: ${res.error.message}`);
      process.exitCode = 1;
      return;
    }
    if (res.status !== 0) {
      if (res.stderr) process.stderr.write(res.stderr);
      if (res.stdout) process.stdout.write(res.stdout);
      process.exitCode = res.status ?? 1;
      return;
    }
    const parsed = JSON.parse(res.stdout);
    if (excludedPlatformSignals.length > 0 && parsed && typeof parsed === "object") {
      if (!parsed.coverage || typeof parsed.coverage !== "object") parsed.coverage = {};
      parsed.coverage.excluded_platform_signals = excludedPlatformSignals;
      if (fellBackToExcluded) {
        parsed.coverage.auto_fallback_from_excluded_paths = true;
      }
    }
    emitInventoryPayload(parsed, Number(parsed.total_red_flags || 0), p);
    return;
  }

  const results = {};
  const filesScannedByPlatform = {};
  let totalFilesWalked = 0;
  let totalFilesScanned = 0;
  let totalEntries = 0;
  let rawTotalRedFlags = 0;

  for (const p of activePlatforms) {
    const res = spawnSync(process.execPath, [GUARD_SCRIPTS[p], "inventory", ...childArgs], {
      encoding: "utf8",
      maxBuffer: GUARD_MAX_BUFFER,
    });
    if (res.error) {
      console.error(`Failed to run ${p} guard inventory: ${res.error.message}`);
      process.exitCode = 1;
      return;
    }
    if (res.status !== 0) {
      if (res.stderr) process.stderr.write(res.stderr);
      if (res.stdout) process.stdout.write(res.stdout);
      process.exitCode = res.status ?? 1;
      return;
    }
    const parsed = JSON.parse(res.stdout);
    results[p] = parsed;
    const walked = Number(parsed.total_files_walked ?? parsed.coverage?.files_walked ?? 0);
    const scanned = Number(parsed.total_files_scanned ?? parsed.coverage?.files_pattern_scanned ?? 0);
    filesScannedByPlatform[p] = scanned;
    totalFilesWalked = Math.max(totalFilesWalked, walked);
    totalFilesScanned = Math.max(totalFilesScanned, scanned);
    totalEntries += Number(parsed.total_entry_points || 0);
    rawTotalRedFlags += Number(parsed.total_red_flags || 0);
  }

  const { supersededTotal, activeByPlatform } = deduplicateCrossSkillRedFlags(results, activePlatforms);
  const totalRedFlags = Math.max(0, rawTotalRedFlags - supersededTotal);

  const aggregated = {
    target: sanitizeDisplayPath(path.resolve(targetDir || ".")),
    platforms: activePlatforms,
    ...(compact ? { compact: true } : {}),
    ...(excludedPlatformSignals.length > 0
      ? {
          excluded_platform_signals: excludedPlatformSignals,
          ...(fellBackToExcluded ? { auto_fallback_from_excluded_paths: true } : {}),
        }
      : {}),
    total_files_walked: totalFilesWalked,
    total_files_scanned: totalFilesScanned,
    files_scanned_by_platform: filesScannedByPlatform,
    total_entry_points: totalEntries,
    total_red_flags: totalRedFlags,
    raw_total_red_flags: rawTotalRedFlags,
    superseded_red_flags: supersededTotal,
    red_flags_by_platform: activeByPlatform,
    deduplication: {
      enabled: true,
      precedence: [
        "CLD-04/05 > SEC-31, CLD-06 > SEC-32 & CLD-13 > SEC-02 (Docker/K8s/CI & cloud creds)",
        "DAT-02 > SEC-08 & DAT-03/04 > SEC-36 (DB TLS & SQL RLS/grants)",
        "DSK-02/06/07/12 > SEC-01/08/31, DSK-06 > CLD-05 & DSK-02/03/07/12 > MOB-02/03/11 (Desktop native/Ollama & shared Rust/Apple FFI)",
        "MOB-01 > SEC-35 & MOB-03 > SEC-08/31 (Mobile public env & Rust FFI TLS)",
      ],
      superseded_count: supersededTotal,
    },
    results,
  };
  emitInventoryPayload(aggregated, totalRedFlags, activePlatforms[0]);
}

async function main() {
  const rawArgs = process.argv.slice(2);

  // Direct subcommand orchestration across standalone web, mobile, and desktop guards
  if (rawArgs.length > 0 && GUARD_SUBCOMMANDS.has(rawArgs[0])) {
    runGuardSubcommand(rawArgs);
    return;
  }

  const opts = parseArgs(rawArgs);
  if (opts.version) {
    console.log(`${PKG.name} v${PKG.version}`);
    return;
  }

  const needsInteractive = !opts.help && !opts.doctor && (!opts.skill || (!opts.target && !opts.customDir));
  const themeMode = await detectTheme(opts.theme, { probeOsc11: needsInteractive });

  if (opts.help) {
    printHelp(themeMode);
    return;
  }
  if (opts.doctor) {
    const doctorRes = runDoctor(opts.dir, PKG, themeMode, { strict: opts.strict });
    if (opts.strict && doctorRes?.hasStrictFailure) {
      process.exitCode = 1;
    }
    return;
  }

  if (needsInteractive) {
    if (!process.stdin.isTTY || !process.stdout.isTTY) {
      renderError("Non-interactive shell detected. Pass --skill <list|all> and --target <preset|all> (or --custom-dir <path>).");
      process.exitCode = 1;
      return;
    }
    const tuiResult = await runTui({
      pkg: PKG,
      dir: opts.dir,
      initialTheme: themeMode,
      initialGlobal: opts.global,
      initialForce: opts.force,
      onExecuteInstall: ({ skillKeys, target, customDir, isGlobal, appendPointer, palette }) =>
        executeAction({
          dir: opts.dir,
          skillKeys,
          target,
          customDir,
          isGlobal,
          update: true,
          uninstall: false,
          force: opts.force,
          appendPointer,
          palette,
        }).summaryLines,
    });
    if (tuiResult && tuiResult.error) {
      renderError(sanitizeDisplayPath(tuiResult.error.message || String(tuiResult.error)));
      process.exitCode = 1;
    }
    return;
  }

  try {
    const palette = createPalette(themeMode);
    const skillKeys = resolveSkills(opts.skill, {
      onDeprecated: (oldName, mappedName) => {
        console.error(
          `Warning: skill name "${oldName}" is deprecated; mapped to "${mappedName}". Update scripts to use "${mappedName}".`
        );
      },
    });
    renderInlineHeader(PKG.name, PKG.version, palette);
    const { summaryLines, skippedCount } = executeAction({
      dir: opts.dir,
      skillKeys,
      target: opts.target,
      customDir: opts.customDir,
      isGlobal: opts.global,
      update: opts.update,
      uninstall: opts.uninstall,
      force: opts.force,
      yes: opts.yes,
      appendPointer: false,
      palette,
    });
    renderNoteBox(opts.uninstall ? "Uninstall Summary" : "Install Summary", summaryLines, palette);
    if (skippedCount > 0) {
      process.exitCode = 1;
      renderOutro(
        palette.amber(
          `${skippedCount} item(s) skipped due to integrity checks. Inspect the files above or re-run with --force (overwrites/deletes local edits).`
        ),
        palette
      );
    } else {
      renderOutro(
        opts.uninstall
          ? palette.muted("Done.")
          : `Ready. Start a new agent session or run ${palette.accent(`npx ${PKG.name} --doctor`)}.`,
        palette
      );
    }
  } catch (err) {
    renderError(sanitizeDisplayPath(err.message || String(err)));
    process.exitCode = 1;
  }
}

main();
