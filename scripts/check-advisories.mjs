#!/usr/bin/env node
/**
 * Multi-platform security advisory radar for sevia (web, mobile, desktop, cloud, data).
 *
 * Combines 5 deterministic primary feeds to eliminate single-feed blind spots:
 *   1. OSV.dev batch API (npm, PyPI, Go, crates.io, Packagist, Maven, Pub)
 *   2. Packagist Security Advisories API (zero-lag PHP ecosystem feed)
 *   3. GitHub Repository Security Advisories API (repo-level GHSAs not yet in OSV)
 *   4. NVD 2.0 CVE API (CNA-assigned mobile/plugin CVEs absent from OSV/GHSA)
 *   5. CISA KEV JSON Catalog (cisagov/kev-data mirror -> [KEV] active-exploitation priority)
 *
 * Cross-references coverage against skills/<platform>-security/.
 * Dev-only maintainer tool (excluded from npm package; zero runtime dependencies).
 *
 * Usage:
 *   node scripts/check-advisories.mjs [--platform web|mobile|desktop|cloud|data|all] [--days 180]
 *                                     [--min-severity LOW|MEDIUM|HIGH|CRITICAL]
 *                                     [--uncovered-only] [--no-nvd] [--no-github] [--no-kev]
 *                                     [--json] [--check-watchlist]
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const VALID_PLATFORMS = ["web", "mobile", "desktop", "cloud", "data"];
const VALID_ECOSYSTEMS = new Set(["npm", "PyPI", "Go", "crates.io", "Packagist", "Maven", "Pub"]);
const VALID_NVD_ECOSYSTEMS = new Set([...VALID_ECOSYSTEMS, "Database"]);
const SEVERITY_RANK = { UNKNOWN: 0, LOW: 1, MODERATE: 2, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const TRIAGED_PATH = path.join(__dirname, "triaged-advisories.json");
const VALID_TRIAGE_DISPOSITIONS = new Set([
  "out_of_scope_third_party",
  "version_bump_only",
  "covered_by_existing_rule",
  "covered_in_other_platform",
]);

const SKILL_DIRS = {
  web: path.join(ROOT, "skills", "sevia-web-security"),
  mobile: path.join(ROOT, "skills", "sevia-mobile-security"),
  desktop: path.join(ROOT, "skills", "sevia-desktop-security"),
  cloud: path.join(ROOT, "skills", "sevia-cloud-security"),
  data: path.join(ROOT, "skills", "sevia-data-security"),
};

/**
 * Curated watchlist covering Layer 3 (Core Frameworks) and Layer 4 (High-Risk
 * Plugins & Bridges) across all 5 standalone skills.
 */
export const WATCHLIST = {
  web: [
    // npm (core web & SSR meta-frameworks, RSC, MCP, auth, parsers, HTTP/WS)
    { ecosystem: "npm", name: "next", role: "core" },
    { ecosystem: "npm", name: "react-server-dom-webpack", role: "core" },
    { ecosystem: "npm", name: "vite", role: "core" },
    { ecosystem: "npm", name: "astro", role: "core" },
    { ecosystem: "npm", name: "nuxt", role: "core" },
    { ecosystem: "npm", name: "nitropack", role: "core" },
    { ecosystem: "npm", name: "h3", role: "core" },
    { ecosystem: "npm", name: "@sveltejs/kit", role: "core" },
    { ecosystem: "npm", name: "react-router", role: "core" },
    { ecosystem: "npm", name: "@tanstack/start-server-core", role: "core" },
    { ecosystem: "npm", name: "@builder.io/qwik", role: "core" },
    { ecosystem: "npm", name: "@solidjs/start", role: "core" },
    { ecosystem: "npm", name: "seroval", role: "plugin" },
    { ecosystem: "npm", name: "@modelcontextprotocol/sdk", role: "plugin" },
    { ecosystem: "npm", name: "hono", role: "core" },
    { ecosystem: "npm", name: "fastify", role: "core" },
    { ecosystem: "npm", name: "express", role: "core" },
    { ecosystem: "npm", name: "undici", role: "plugin" },
    { ecosystem: "npm", name: "axios", role: "plugin" },
    { ecosystem: "npm", name: "dompurify", role: "plugin" },
    { ecosystem: "npm", name: "marked", role: "plugin" },
    { ecosystem: "npm", name: "jsonwebtoken", role: "plugin" },
    { ecosystem: "npm", name: "jose", role: "plugin" },
    { ecosystem: "npm", name: "next-auth", role: "plugin" },
    { ecosystem: "npm", name: "better-auth", role: "plugin" },
    { ecosystem: "npm", name: "@supabase/supabase-js", role: "plugin" },
    { ecosystem: "npm", name: "@supabase/ssr", role: "plugin" },
    { ecosystem: "npm", name: "multer", role: "plugin" },
    { ecosystem: "npm", name: "sharp", role: "plugin" },
    { ecosystem: "npm", name: "socket.io", role: "plugin" },
    { ecosystem: "npm", name: "ws", role: "plugin" },
    { ecosystem: "npm", name: "tar", role: "plugin" },
    // PyPI
    { ecosystem: "PyPI", name: "fastapi", role: "core" },
    { ecosystem: "PyPI", name: "starlette", role: "core" },
    { ecosystem: "PyPI", name: "django", role: "core" },
    { ecosystem: "PyPI", name: "flask", role: "core" },
    { ecosystem: "PyPI", name: "pyjwt", role: "plugin" },
    { ecosystem: "PyPI", name: "authlib", role: "plugin" },
    { ecosystem: "PyPI", name: "cryptography", role: "plugin" },
    { ecosystem: "PyPI", name: "urllib3", role: "plugin" },
    { ecosystem: "PyPI", name: "aiohttp", role: "plugin" },
    { ecosystem: "PyPI", name: "jinja2", role: "plugin" },
    { ecosystem: "PyPI", name: "mcp", role: "plugin" },
    // Go
    { ecosystem: "Go", name: "github.com/gin-gonic/gin", role: "core" },
    { ecosystem: "Go", name: "github.com/labstack/echo/v4", role: "core" },
    { ecosystem: "Go", name: "github.com/gofiber/fiber/v3", role: "core" },
    { ecosystem: "Go", name: "github.com/golang-jwt/jwt/v5", role: "plugin" },
    { ecosystem: "Go", name: "golang.org/x/crypto", role: "plugin" },
    { ecosystem: "Go", name: "golang.org/x/net", role: "plugin" },
    // Rust (crates.io)
    { ecosystem: "crates.io", name: "axum", role: "core" },
    { ecosystem: "crates.io", name: "actix-web", role: "core" },
    { ecosystem: "crates.io", name: "tower-http", role: "plugin" },
    { ecosystem: "crates.io", name: "reqwest", role: "plugin" },
    { ecosystem: "crates.io", name: "rustls", role: "plugin" },
    { ecosystem: "crates.io", name: "jsonwebtoken", role: "plugin" },
    { ecosystem: "crates.io", name: "rkyv", role: "plugin" },
    { ecosystem: "crates.io", name: "serde_json", role: "plugin" },
    { ecosystem: "crates.io", name: "zip", role: "plugin" },
    { ecosystem: "crates.io", name: "tar", role: "plugin" },
    { ecosystem: "crates.io", name: "wasmtime", role: "plugin" },
    // PHP (Packagist)
    { ecosystem: "Packagist", name: "laravel/framework", role: "core" },
    { ecosystem: "Packagist", name: "symfony/http-foundation", role: "core" },
    { ecosystem: "Packagist", name: "symfony/security-http", role: "core" },
    { ecosystem: "Packagist", name: "twig/twig", role: "plugin" },
    { ecosystem: "Packagist", name: "guzzlehttp/guzzle", role: "plugin" },
    { ecosystem: "Packagist", name: "livewire/livewire", role: "plugin" },
    // Java (Maven)
    { ecosystem: "Maven", name: "org.springframework.security:spring-security-core", role: "core" },
    { ecosystem: "Maven", name: "org.springframework:spring-web", role: "core" },
    { ecosystem: "Maven", name: "org.apache.tomcat.embed:tomcat-embed-core", role: "core" },
    { ecosystem: "Maven", name: "com.fasterxml.jackson.core:jackson-databind", role: "plugin" },
  ],
  mobile: [
    // React Native / Expo / Capacitor
    { ecosystem: "npm", name: "react-native", role: "core" },
    { ecosystem: "npm", name: "@react-native-community/cli", role: "core" },
    { ecosystem: "npm", name: "@react-native-community/cli-server-api", role: "plugin" },
    { ecosystem: "npm", name: "expo", role: "core" },
    { ecosystem: "npm", name: "expo-router", role: "plugin" },
    { ecosystem: "npm", name: "expo-updates", role: "plugin" },
    { ecosystem: "npm", name: "expo-secure-store", role: "plugin" },
    { ecosystem: "npm", name: "expo-auth-session", role: "plugin" },
    { ecosystem: "npm", name: "react-native-webview", role: "plugin" },
    { ecosystem: "npm", name: "react-native-keychain", role: "plugin" },
    { ecosystem: "npm", name: "react-native-mmkv", role: "plugin" },
    { ecosystem: "npm", name: "react-native-pure-jwt", role: "plugin" },
    { ecosystem: "npm", name: "@capacitor/core", role: "core" },
    { ecosystem: "npm", name: "@capacitor/android", role: "plugin" },
    { ecosystem: "npm", name: "@capacitor/ios", role: "plugin" },
    // Flutter / Dart (Pub)
    { ecosystem: "Pub", name: "flutter_secure_storage", role: "plugin" },
    { ecosystem: "Pub", name: "flutter_inappwebview", role: "plugin" },
    { ecosystem: "Pub", name: "webview_flutter", role: "plugin" },
    { ecosystem: "Pub", name: "file_picker", role: "plugin" },
    { ecosystem: "Pub", name: "dio", role: "plugin" },
    { ecosystem: "Pub", name: "go_router", role: "plugin" },
    { ecosystem: "Pub", name: "flutter_appauth", role: "plugin" },
    // Native FFI & Tauri Mobile v2
    { ecosystem: "crates.io", name: "tauri", role: "core" },
    { ecosystem: "crates.io", name: "tauri-plugin-http", role: "plugin" },
    { ecosystem: "crates.io", name: "tauri-plugin-dialog", role: "plugin" },
    { ecosystem: "crates.io", name: "tauri-plugin-opener", role: "plugin" },
    { ecosystem: "crates.io", name: "uniffi", role: "plugin" },
    { ecosystem: "crates.io", name: "flutter_rust_bridge", role: "plugin" },
    { ecosystem: "crates.io", name: "jni", role: "plugin" },
    { ecosystem: "crates.io", name: "rustls-platform-verifier", role: "plugin" },
  ],
  desktop: [
    // Electron & Tauri JS plugins
    { ecosystem: "npm", name: "electron", role: "core" },
    { ecosystem: "npm", name: "@electron/fuses", role: "plugin" },
    { ecosystem: "npm", name: "@electron/asar", role: "plugin" },
    { ecosystem: "npm", name: "electron-builder", role: "plugin" },
    { ecosystem: "npm", name: "app-builder-lib", role: "plugin" },
    { ecosystem: "npm", name: "builder-util-runtime", role: "plugin" },
    { ecosystem: "npm", name: "electron-updater", role: "plugin" },
    { ecosystem: "npm", name: "@tauri-apps/api", role: "core" },
    { ecosystem: "npm", name: "@tauri-apps/plugin-http", role: "plugin" },
    { ecosystem: "npm", name: "@tauri-apps/plugin-dialog", role: "plugin" },
    { ecosystem: "npm", name: "@tauri-apps/plugin-updater", role: "plugin" },
    { ecosystem: "npm", name: "@tauri-apps/plugin-shell", role: "plugin" },
    { ecosystem: "npm", name: "@tauri-apps/plugin-opener", role: "plugin" },
    { ecosystem: "npm", name: "@tauri-apps/plugin-fs", role: "plugin" },
    // Tauri v2, Rust Native Desktop GUI & Wails crates/modules
    { ecosystem: "crates.io", name: "tauri", role: "core" },
    { ecosystem: "crates.io", name: "tauri-plugin-http", role: "plugin" },
    { ecosystem: "crates.io", name: "tauri-plugin-dialog", role: "plugin" },
    { ecosystem: "crates.io", name: "tauri-plugin-updater", role: "plugin" },
    { ecosystem: "crates.io", name: "tauri-plugin-shell", role: "plugin" },
    { ecosystem: "crates.io", name: "tauri-plugin-opener", role: "plugin" },
    { ecosystem: "crates.io", name: "tauri-plugin-fs", role: "plugin" },
    { ecosystem: "crates.io", name: "tauri-plugin-deep-link", role: "plugin" },
    { ecosystem: "crates.io", name: "wry", role: "plugin" },
    { ecosystem: "crates.io", name: "tao", role: "plugin" },
    { ecosystem: "crates.io", name: "egui", role: "core" },
    { ecosystem: "crates.io", name: "eframe", role: "core" },
    { ecosystem: "crates.io", name: "iced", role: "core" },
    { ecosystem: "crates.io", name: "slint", role: "core" },
    { ecosystem: "crates.io", name: "gtk4", role: "core" },
    { ecosystem: "crates.io", name: "keyring", role: "plugin" },
    { ecosystem: "crates.io", name: "webbrowser", role: "plugin" },
    { ecosystem: "crates.io", name: "self_update", role: "plugin" },
    { ecosystem: "crates.io", name: "wasmtime", role: "plugin" },
    { ecosystem: "Go", name: "github.com/wailsapp/wails/v2", role: "core" },
  ],
  cloud: [
    // IaC, Kubernetes, Container Runtime, GitOps & Policy Engines
    { ecosystem: "Go", name: "github.com/opentofu/opentofu", role: "core" },
    { ecosystem: "Go", name: "github.com/argoproj/argo-cd/v2", role: "core" },
    { ecosystem: "Go", name: "github.com/argoproj/argo-cd/v3", role: "core" },
    { ecosystem: "Go", name: "github.com/kyverno/kyverno", role: "plugin" },
    { ecosystem: "Go", name: "github.com/containerd/containerd", role: "core" },
    { ecosystem: "Go", name: "github.com/containerd/containerd/v2", role: "core" },
    { ecosystem: "Go", name: "github.com/opencontainers/runc", role: "core" },
    { ecosystem: "Go", name: "helm.sh/helm/v3", role: "core" },
    { ecosystem: "Go", name: "helm.sh/helm/v4", role: "core" },
    { ecosystem: "Go", name: "github.com/external-secrets/external-secrets", role: "plugin" },
    { ecosystem: "npm", name: "aws-cdk-lib", role: "core" },
    { ecosystem: "npm", name: "@pulumi/pulumi", role: "core" },
    { ecosystem: "PyPI", name: "kubernetes", role: "plugin" },
  ],
  data: [
    // Database Drivers, ORMs, Caches & Workers
    { ecosystem: "npm", name: "pg", role: "core" },
    { ecosystem: "npm", name: "mysql2", role: "core" },
    { ecosystem: "npm", name: "mongodb", role: "core" },
    { ecosystem: "npm", name: "ioredis", role: "plugin" },
    { ecosystem: "npm", name: "redis", role: "plugin" },
    { ecosystem: "npm", name: "prisma", role: "core" },
    { ecosystem: "npm", name: "drizzle-orm", role: "core" },
    { ecosystem: "PyPI", name: "celery", role: "plugin" },
    { ecosystem: "PyPI", name: "pymongo", role: "core" },
    { ecosystem: "PyPI", name: "psycopg", role: "core" },
    { ecosystem: "PyPI", name: "sqlalchemy", role: "core" },
    { ecosystem: "Go", name: "github.com/jackc/pgx/v5", role: "core" },
    { ecosystem: "Go", name: "github.com/redis/go-redis/v9", role: "plugin" },
    { ecosystem: "Go", name: "go.mongodb.org/mongo-driver", role: "core" },
    { ecosystem: "Maven", name: "org.postgresql:postgresql", role: "core" },
    { ecosystem: "crates.io", name: "sqlx", role: "core" },
  ],
};

/**
 * Curated GitHub repositories checked via /repos/<owner>/<repo>/security-advisories
 * to catch repo-level GHSAs before or without OSV ingestion (e.g., Electron, Tauri,
 * Tauri plugins-workspace, Supabase Auth/Realtime, MCP SDK).
 */
export const REPO_WATCHLIST = {
  web: [
    "vercel/next.js",
    "vitejs/vite",
    "withastro/astro",
    "nuxt/nuxt",
    "nitrojs/nitro",
    "h3js/h3",
    "sveltejs/kit",
    "remix-run/react-router",
    "TanStack/router",
    "QwikDev/qwik",
    "solidjs/solid-start",
    "lxsmnsyc/seroval",
    "modelcontextprotocol/typescript-sdk",
    "modelcontextprotocol/python-sdk",
    "supabase/auth",
    "supabase/realtime",
    "better-auth/better-auth",
    "honojs/hono",
    "laravel/framework",
  ],
  mobile: [
    "tauri-apps/tauri",
    "tauri-apps/plugins-workspace",
    "react-native-webview/react-native-webview",
    "react/react-native",
    "expo/expo",
    "flutter/flutter",
    "ionic-team/capacitor",
  ],
  desktop: [
    "electron/electron",
    "electron-userland/electron-builder",
    "tauri-apps/tauri",
    "tauri-apps/plugins-workspace",
    "flatpak/flatpak",
    "flatpak/xdg-desktop-portal",
    "sparkle-project/Sparkle",
    "velopack/velopack",
    "wailsapp/wails",
  ],
  cloud: [
    "opentofu/opentofu",
    "kubernetes/kubernetes",
    "kubernetes/ingress-nginx",
    "argoproj/argo-cd",
    "fluxcd/flux2",
    "kyverno/kyverno",
    "containerd/containerd",
    "opencontainers/runc",
    "helm/helm",
  ],
  data: [
    "redis/redis",
    "valkey-io/valkey",
    "valkey-io/valkey-search",
    "mongodb/mongo",
    "prisma/orm",
    "jackc/pgx",
    "pgjdbc/pgjdbc",
  ],
};

/**
 * Focused NVD 2.0 keyword probes for high-risk mobile/desktop plugins whose
 * CNA-assigned CVEs are frequently absent from OSV/GHSA (kept compact to respect
 * NVD's unauthenticated rate limit; set NVD_API_KEY for faster queries).
 */
export const NVD_WATCHLIST = {
  web: [],
  mobile: [
    { keyword: "react-native-webview", pkg: "react-native-webview", ecosystem: "npm" },
    { keyword: "react-native-pure-jwt", pkg: "react-native-pure-jwt", ecosystem: "npm" },
    { keyword: "file_picker", pkg: "file_picker", ecosystem: "Pub" },
    { keyword: "tauri", pkg: "tauri-apps/plugins-workspace", ecosystem: "crates.io", matchRe: /\btauri(?:-plugin-[a-z-]+|\s+(?:http|dialog|updater|shell|opener|fs|deep-link|sql|store|stronghold)\s+plugin)\b/i },
  ],
  desktop: [
    { keyword: "tauri", pkg: "tauri-apps/plugins-workspace", ecosystem: "crates.io", matchRe: /\btauri(?:-plugin-[a-z-]+|\s+(?:http|dialog|updater|shell|opener|fs|deep-link|sql|store|stronghold)\s+plugin)\b/i },
    { keyword: "electron-updater", pkg: "electron-updater", ecosystem: "npm" },
  ],
  cloud: [
    {
      keyword: "ingress-nginx",
      pkg: "kubernetes/ingress-nginx",
      ecosystem: "Go",
      cpePrefixes: ["cpe:2.3:a:kubernetes:ingress-nginx:", "cpe:2.3:a:kubernetes:ingress_nginx:"],
    },
    {
      keyword: "argocd",
      pkg: "argoproj/argo-cd",
      ecosystem: "Go",
      cpePrefixes: [
        "cpe:2.3:a:argoproj:argo_cd:",
        "cpe:2.3:a:argoproj:argo-cd:",
        "cpe:2.3:a:argoproj:argo_continuous_delivery:",
        "cpe:2.3:a:linuxfoundation:argo_cd:",
        "cpe:2.3:a:linuxfoundation:argo-cd:",
      ],
      matchRe: /\bargo\s*cd\b/i,
    },
  ],
  data: [
    {
      keyword: "postgresql",
      pkg: "postgresql/postgresql",
      ecosystem: "Database",
      cpePrefixes: ["cpe:2.3:a:postgresql:postgresql:"],
      matchRe:
        /(?:^(?:Use after free|Type confusion|Heap-based|Stack-based|Buffer(?:\s+over-read|\s+overflow)?|Integer|Memory\s+(?:disclosure|corruption)|Privilege\s+escalation|Missing\s+(?:authorization|validation|authentication)|Improper|SQL\s+injection|Untrusted|Uncontrolled|Exposure|Operation|External|Inconsistent|Uncaught|Out-of-bounds)\b[^\n]{0,100}\bin\s+PostgreSQL\b|^(?:In\s+)?PostgreSQL\s+(?:(?:versions?\s+)?(?:before|prior\s+to|through|up\s+to|v?(?:1[3-9]|[2-9]\d)\b)|Server\b|allows\b)|\b(?:pg_dump|pg_restore|vacuumdb|reindexdb|libpq)\b)/i,
    },
    {
      keyword: "valkey",
      pkg: "valkey-io/valkey",
      ecosystem: "Database",
      cpePrefixes: [
        "cpe:2.3:a:lfprojects:valkey:",
        "cpe:2.3:a:lfprojects:valkey-search:",
        "cpe:2.3:a:lfprojects:valkey_search:",
        "cpe:2.3:a:lfprojects:valkey-json:",
        "cpe:2.3:a:lfprojects:valkey_json:",
        "cpe:2.3:a:valkey-io:valkey:",
        "cpe:2.3:a:valkey-io:valkey-search:",
        "cpe:2.3:a:valkey-io:valkey_search:",
        "cpe:2.3:a:valkey-io:valkey-json:",
        "cpe:2.3:a:valkey:valkey:",
        "cpe:2.3:a:valkey:valkey-search:",
        "cpe:2.3:a:valkey:valkey-json:",
        "cpe:2.3:a:linuxfoundation:valkey:",
      ],
      matchRe: /\bvalkey(?:\s+(?:server|before|prior|up to|7\.|8\.|9\.)|-server|-search|-json)\b/i,
    },
  ],
};

const PATTERN_TRIAGE_RE =
  /\b(?:opt-in|redirect|bypass|origin|injection|traversal|zip-?slip|symlink|sandbox|escape|scope|deserializ|rce|command execution|ssrf|xss|csrf|webview|ipc|alg(?:orithm)?|signature|privilege|smuggl|desync|prototype|downgrade|recursive|path|arbitrary file|open redirect|oauth|jwt|cors|csp|asar|certificate)\b/i;

function printUsage() {
  console.error(
    [
      "Usage:",
      "  node scripts/check-advisories.mjs [--platform web|mobile|desktop|cloud|data|all] [--days <N>]",
      "                                    [--min-severity LOW|MEDIUM|HIGH|CRITICAL]",
      "                                    [--uncovered-only] [--no-nvd] [--no-github] [--no-kev]",
      "                                    [--json] [--check-watchlist]",
    ].join("\n")
  );
}

function parseArgs(argv) {
  const opts = {
    platform: "all",
    days: 180,
    minSeverity: "MEDIUM",
    uncoveredOnly: false,
    noNvd: false,
    noGithub: false,
    noKev: false,
    json: false,
    checkWatchlist: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      printUsage();
      process.exit(0);
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--uncovered-only") {
      opts.uncoveredOnly = true;
    } else if (arg === "--no-nvd") {
      opts.noNvd = true;
    } else if (arg === "--no-github") {
      opts.noGithub = true;
    } else if (arg === "--no-kev") {
      opts.noKev = true;
    } else if (arg === "--check-watchlist") {
      opts.checkWatchlist = true;
    } else if (arg === "--platform") {
      const val = argv[++i];
      if (!val || (!VALID_PLATFORMS.includes(val) && val !== "all")) {
        console.error(`Invalid --platform "${val}". Expected web, mobile, desktop, cloud, data, or all.`);
        process.exit(1);
      }
      opts.platform = val;
    } else if (arg === "--days") {
      const val = Number(argv[++i]);
      if (!Number.isInteger(val) || val < 1 || val > 3650) {
        console.error("Invalid --days value (expected integer 1..3650).");
        process.exit(1);
      }
      opts.days = val;
    } else if (arg === "--min-severity") {
      const val = String(argv[++i] || "").toUpperCase();
      if (!["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(val)) {
        console.error(`Invalid --min-severity "${val}". Expected LOW, MEDIUM, HIGH, or CRITICAL.`);
        process.exit(1);
      }
      opts.minSeverity = val;
    } else {
      console.error(`Unknown option: ${arg}`);
      printUsage();
      process.exit(1);
    }
  }
  return opts;
}

export function loadTriagedAdvisories(filePath = TRIAGED_PATH) {
  const errors = [];
  const byId = new Map();
  if (!fs.existsSync(filePath)) {
    return { valid: true, count: 0, byId, errors };
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, ""));
  } catch (err) {
    return { valid: false, count: 0, byId, errors: [`Failed to parse triaged-advisories.json: ${err.message}`] };
  }
  if (!parsed || typeof parsed !== "object" || parsed.schema_version !== 1 || !Array.isArray(parsed.entries)) {
    return { valid: false, count: 0, byId, errors: ["triaged-advisories.json must have schema_version: 1 and an entries array."] };
  }
  for (let idx = 0; idx < parsed.entries.length; idx++) {
    const e = parsed.entries[idx];
    const id = typeof e?.id === "string" ? e.id.trim().toUpperCase() : "";
    if (
      !id ||
      !/^(?:CVE-\d{4}-\d{4,}|GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}|RUSTSEC-\d{4}-\d{4}|PKSA-[A-Z0-9-]+|GO-\d{4}-\d{4,}|PYSEC-\d{4}-\d{4,})$/i.test(
        id
      )
    ) {
      errors.push(`triaged-advisories.json entries[${idx}]: invalid advisory id "${e?.id}"`);
      continue;
    }
    if (!Array.isArray(e.platforms) || e.platforms.length === 0 || !e.platforms.every((p) => VALID_PLATFORMS.includes(p) || p === "all")) {
      errors.push(`triaged-advisories.json entries[${idx}] (${id}): invalid platforms list`);
      continue;
    }
    if (!VALID_TRIAGE_DISPOSITIONS.has(e.disposition)) {
      errors.push(`triaged-advisories.json entries[${idx}] (${id}): invalid disposition "${e.disposition}"`);
      continue;
    }
    const parsedTriagedMs =
      typeof e.triaged_on === "string" && /^\d{4}-\d{2}-\d{2}$/.test(e.triaged_on)
        ? Date.parse(`${e.triaged_on}T00:00:00Z`)
        : NaN;
    const validCalendarDate =
      !Number.isNaN(parsedTriagedMs) && new Date(parsedTriagedMs).toISOString().slice(0, 10) === e.triaged_on;
    if (!validCalendarDate) {
      errors.push(`triaged-advisories.json entries[${idx}] (${id}): invalid triaged_on date "${e.triaged_on}"`);
      continue;
    }
    if (typeof e.reason !== "string" || e.reason.trim().length < 10) {
      errors.push(`triaged-advisories.json entries[${idx}] (${id}): reason must be at least 10 chars`);
      continue;
    }
    if (byId.has(id)) {
      errors.push(`triaged-advisories.json: duplicate advisory id "${id}"`);
      continue;
    }
    byId.set(id, {
      id,
      platforms: new Set(e.platforms),
      disposition: e.disposition,
      triaged_on: e.triaged_on,
      reason: e.reason.trim(),
    });
  }
  return { valid: errors.length === 0, count: byId.size, byId, errors };
}

export function resolveTriageStatus(dedupeTokens, platform, inKev, triagedMap) {
  let matched = null;
  if (triagedMap && triagedMap.size > 0) {
    for (const tok of dedupeTokens) {
      const hit = triagedMap.get(String(tok).toUpperCase());
      if (hit && (hit.platforms.has("all") || hit.platforms.has(platform))) {
        matched = hit;
        break;
      }
    }
  }
  if (!matched) {
    return { triaged: false, overriddenByKev: false, entry: null };
  }
  // CISA KEV actively exploited CVEs are NEVER suppressed by triage entries.
  if (inKev) {
    return { triaged: false, overriddenByKev: true, entry: matched };
  }
  return { triaged: true, overriddenByKev: false, entry: matched };
}

export function validateWatchlist() {
  const errors = [];
  let total = 0;
  let totalRepos = 0;
  let totalNvd = 0;
  for (const platform of VALID_PLATFORMS) {
    const entries = WATCHLIST[platform];
    if (!Array.isArray(entries) || entries.length === 0) {
      errors.push(`WATCHLIST.${platform} must be a non-empty array`);
      continue;
    }
    const seen = new Set();
    for (const item of entries) {
      total++;
      if (!item || typeof item.name !== "string" || !item.name.trim()) {
        errors.push(`WATCHLIST.${platform}: invalid entry name`);
        continue;
      }
      if (!VALID_ECOSYSTEMS.has(item.ecosystem)) {
        errors.push(`WATCHLIST.${platform}: unsupported ecosystem "${item.ecosystem}" for "${item.name}"`);
      }
      if (!["core", "plugin"].includes(item.role)) {
        errors.push(`WATCHLIST.${platform}: invalid role "${item.role}" for "${item.name}"`);
      }
      const key = `${item.ecosystem}:${item.name.toLowerCase()}`;
      if (seen.has(key)) {
        errors.push(`WATCHLIST.${platform}: duplicate entry "${key}"`);
      }
      seen.add(key);
    }

    const repos = REPO_WATCHLIST[platform];
    if (!Array.isArray(repos)) {
      errors.push(`REPO_WATCHLIST.${platform} must be an array`);
    } else {
      const seenRepo = new Set();
      for (const r of repos) {
        totalRepos++;
        if (typeof r !== "string" || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(r)) {
          errors.push(`REPO_WATCHLIST.${platform}: invalid owner/repo "${r}"`);
        } else if (seenRepo.has(r.toLowerCase())) {
          errors.push(`REPO_WATCHLIST.${platform}: duplicate repo "${r}"`);
        } else {
          seenRepo.add(r.toLowerCase());
        }
      }
    }

    const nvdList = NVD_WATCHLIST[platform];
    if (!Array.isArray(nvdList)) {
      errors.push(`NVD_WATCHLIST.${platform} must be an array`);
    } else {
      for (const n of nvdList) {
        totalNvd++;
        if (!n || typeof n.keyword !== "string" || !n.keyword.trim() || !VALID_NVD_ECOSYSTEMS.has(n.ecosystem)) {
          errors.push(`NVD_WATCHLIST.${platform}: invalid entry ${JSON.stringify(n)}`);
        }
        if (
          n?.cpePrefixes !== undefined &&
          (!Array.isArray(n.cpePrefixes) ||
            n.cpePrefixes.length === 0 ||
            !n.cpePrefixes.every((p) => typeof p === "string" && p.startsWith("cpe:2.3:")))
        ) {
          errors.push(`NVD_WATCHLIST.${platform}: invalid cpePrefixes for "${n.keyword}"`);
        }
      }
    }
  }

  const triagedCheck = loadTriagedAdvisories();
  if (!triagedCheck.valid) {
    errors.push(...triagedCheck.errors);
  }

  return {
    valid: errors.length === 0,
    total_packages: total,
    total_repos: totalRepos,
    total_nvd_probes: totalNvd,
    total_triaged: triagedCheck.count,
    errors,
  };
}

const MAX_RESPONSE_BYTES = 25 * 1024 * 1024;
const MAX_GITHUB_PAGES = 10;
const MAX_NVD_PAGES = 10;

async function readBoundedText(res, url, maxBytes = MAX_RESPONSE_BYTES) {
  const cl = Number(res.headers.get("content-length"));
  if (Number.isFinite(cl) && cl > maxBytes) {
    throw new Error(`Response too large (${cl} bytes > ${maxBytes}) from ${url}`);
  }
  if (!res.body) {
    const text = await res.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new Error(`Response exceeded ${maxBytes} bytes from ${url}`);
    }
    return text;
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`Response exceeded ${maxBytes} bytes from ${url}`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

export function isTransientHttpStatus(status) {
  return status === 408 || status === 429 || (status >= 500 && status <= 504);
}

export function parseRetryAfterMs(headerVal, fallbackMs, nowMs = Date.now()) {
  if (!headerVal) return fallbackMs;
  const raw = String(headerVal).trim();
  if (!raw) return fallbackMs;
  const secs = Number(raw);
  if (Number.isFinite(secs) && secs >= 0) {
    return Math.min(Math.max(Math.round(secs * 1000), 250), 10000);
  }
  const parsedMs = Date.parse(raw);
  if (!Number.isNaN(parsedMs)) {
    const delta = parsedMs - nowMs;
    if (delta <= 0) return 250;
    return Math.min(Math.max(Math.round(delta), 250), 10000);
  }
  return fallbackMs;
}

export function resolveSameOriginHttpsRedirect(currentUrl, locationHeader) {
  if (!locationHeader) return null;
  try {
    const cur = new URL(currentUrl);
    const next = new URL(String(locationHeader).trim(), cur);
    if (cur.protocol !== "https:" || next.protocol !== "https:") return null;
    if (next.origin !== cur.origin) return null;
    if (next.username || next.password) return null;
    return next.toString();
  } catch {
    return null;
  }
}

export function formatFetchError(err) {
  if (!err) return "unknown fetch error";
  const msg = String(err.message || "fetch error");
  const causeMsg =
    err.cause && typeof err.cause === "object"
      ? String(err.cause.message || err.cause.code || "")
      : "";
  if (causeMsg && !msg.includes(causeMsg)) {
    return `${msg} (${causeMsg})`;
  }
  return msg;
}

export function shouldRetryFetchError(err) {
  if (!err || err.noRetry === true || err instanceof SyntaxError) return false;
  const msg = String(err.message || "");
  const causeMsg = String(err?.cause?.message || "");
  if (/^HTTP \d\d\d\b/.test(msg)) return false;
  if (msg.includes("Response too large") || msg.includes("Response exceeded")) return false;
  if (/redirect/i.test(msg) || /redirect/i.test(causeMsg)) return false;
  return true;
}

const MAX_SAME_ORIGIN_REDIRECTS = 2;

async function fetchJsonWithMeta(url, options = {}) {
  const maxAttempts = Number.isInteger(options.maxAttempts) && options.maxAttempts >= 1 ? options.maxAttempts : 3;
  const timeoutMs = Number.isInteger(options.timeoutMs) && options.timeoutMs > 0 ? options.timeoutMs : 25000;
  const { maxAttempts: _ma, timeoutMs: _tm, ...fetchOpts } = options;
  let lastErr = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      let currentUrl = url;
      let res = null;
      let hops = 0;
      while (true) {
        res = await fetch(currentUrl, {
          ...fetchOpts,
          redirect: "manual",
          signal: AbortSignal.timeout(timeoutMs),
          headers: {
            "User-Agent": "sevia-advisory-radar/1.0",
            ...(fetchOpts.headers || {}),
          },
        });
        if (res.status >= 300 && res.status < 400 && [301, 302, 303, 307, 308].includes(res.status)) {
          const location = res.headers.get("location");
          if (res.body && typeof res.body.cancel === "function") {
            res.body.cancel().catch(() => {});
          }
          const nextUrl = resolveSameOriginHttpsRedirect(currentUrl, location);
          if (!nextUrl) {
            const redirErr = new Error(
              `Blocked redirect (HTTP ${res.status}) from ${currentUrl} -> ${location || "<missing>"}`
            );
            redirErr.noRetry = true;
            throw redirErr;
          }
          if (hops >= MAX_SAME_ORIGIN_REDIRECTS) {
            const hopErr = new Error(`Too many same-origin redirects (${hops}) from ${url}`);
            hopErr.noRetry = true;
            throw hopErr;
          }
          currentUrl = nextUrl;
          hops++;
          continue;
        }
        break;
      }
      if (!res.ok) {
        const retryAfter = res.headers.get("retry-after");
        const rateLimitRemaining = res.headers.get("x-ratelimit-remaining");
        const isSecondaryRateLimit = res.status === 403 && Boolean(retryAfter);
        const err = new Error(`HTTP ${res.status} from ${currentUrl}`);
        err.httpStatus = res.status;
        err.retryAfter = retryAfter;
        err.rateLimitRemaining = rateLimitRemaining;
        if (attempt < maxAttempts && (isTransientHttpStatus(res.status) || isSecondaryRateLimit)) {
          const baseDelay = res.status === 429 || isSecondaryRateLimit ? 6500 : 1200 * attempt;
          const waitMs = parseRetryAfterMs(retryAfter, baseDelay);
          await new Promise((r) => setTimeout(r, waitMs));
          lastErr = err;
          continue;
        }
        err.noRetry = true;
        throw err;
      }
      const text = await readBoundedText(res, currentUrl);
      return { data: JSON.parse(text), headers: res.headers };
    } catch (err) {
      lastErr = err;
      if (attempt < maxAttempts && shouldRetryFetchError(err)) {
        await new Promise((r) => setTimeout(r, 1200 * attempt));
        continue;
      }
      throw err;
    }
  }
  throw lastErr || new Error(`Failed fetching ${url}`);
}

async function fetchJson(url, options = {}) {
  const { data } = await fetchJsonWithMeta(url, options);
  return data;
}

function parseNextLinkHeader(linkHeader, expectedOrigin) {
  if (!linkHeader) return null;
  for (const part of String(linkHeader).split(",")) {
    const match = /<([^>]+)>\s*;\s*rel="next"/i.exec(part.trim());
    if (!match) continue;
    try {
      const parsed = new URL(match[1]);
      if (parsed.origin === expectedOrigin && parsed.protocol === "https:") {
        return parsed.toString();
      }
    } catch {
      return null;
    }
  }
  return null;
}

function collectSkillCorpusText(skillDir) {
  const chunks = [];
  function walk(dir) {
    if (!fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && /\.(?:md|json|cjs)$/i.test(entry.name)) {
        chunks.push(fs.readFileSync(full, "utf8"));
      }
    }
  }
  walk(skillDir);
  return chunks.join("\n");
}

function normalizeSeverity(vuln) {
  const dbSev = String(vuln.database_specific?.severity || "").toUpperCase();
  if (dbSev === "MODERATE") return "MEDIUM";
  if (["LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(dbSev)) return dbSev;

  // Fallback: inspect CVSS score if present in ecosystem/database_specific or severity vector
  for (const s of vuln.severity || []) {
    const scoreNum = Number(s.score);
    if (!Number.isNaN(scoreNum)) {
      if (scoreNum >= 9.0) return "CRITICAL";
      if (scoreNum >= 7.0) return "HIGH";
      if (scoreNum >= 4.0) return "MEDIUM";
      if (scoreNum > 0) return "LOW";
    }
  }
  return "UNKNOWN";
}

function extractFixedVersions(vuln, pkgName, ecosystem) {
  const fixed = new Set();
  for (const aff of vuln.affected || []) {
    if (
      aff.package?.name?.toLowerCase() !== pkgName.toLowerCase() ||
      (aff.package?.ecosystem && aff.package.ecosystem !== ecosystem)
    ) {
      continue;
    }
    for (const r of aff.ranges || []) {
      for (const ev of r.events || []) {
        if (ev.fixed) fixed.add(ev.fixed);
      }
    }
  }
  return [...fixed].slice(0, 6);
}

function vulnAffectsExactPackage(vuln, pkgName, ecosystem) {
  const affs = vuln.affected || [];
  if (affs.length === 0) return false;
  return affs.some(
    (a) =>
      a.package?.name?.toLowerCase() === pkgName.toLowerCase() &&
      (!a.package?.ecosystem || a.package.ecosystem === ecosystem)
  );
}

async function queryOsvBatch(packages) {
  const results = [];
  const chunkSize = 50;
  for (let i = 0; i < packages.length; i += chunkSize) {
    const chunk = packages.slice(i, i + chunkSize);
    const body = {
      queries: chunk.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem } })),
    };
    const data = await fetchJson("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const batchResults = Array.isArray(data.results) ? data.results : [];
    for (let j = 0; j < chunk.length; j++) {
      results.push({ pkg: chunk[j], vulns: batchResults[j]?.vulns || [] });
    }
  }
  return results;
}

async function fetchVulnsWithConcurrency(ids, concurrency = 8) {
  const map = new Map();
  let cursor = 0;
  async function worker() {
    while (cursor < ids.length) {
      const id = ids[cursor++];
      try {
        const detail = await fetchJson(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`);
        map.set(id, detail);
      } catch (err) {
        map.set(id, { id, _error: err.message });
      }
    }
  }
  const workers = Array.from({ length: Math.min(concurrency, Math.max(1, ids.length)) }, () => worker());
  await Promise.all(workers);
  return map;
}

async function queryPackagistAdvisories(pkgNames, cutoffMs) {
  if (pkgNames.length === 0) return [];
  const params = pkgNames.map((n) => `packages[]=${encodeURIComponent(n)}`).join("&");
  const data = await fetchJson(`https://packagist.org/api/security-advisories/?${params}`);
  const out = [];
  const advMap = data?.advisories || {};
  for (const [pkgName, list] of Object.entries(advMap)) {
    for (const adv of list || []) {
      const pubMs = Date.parse(adv.reportedAt || "");
      if (Number.isNaN(pubMs) || pubMs < cutoffMs) continue;
      const sev = String(adv.severity || "UNKNOWN").toUpperCase();
      out.push({
        id: adv.cve || adv.advisoryId,
        aliases: [adv.cve, adv.advisoryId].filter(Boolean),
        package: pkgName,
        ecosystem: "Packagist",
        published: adv.reportedAt || "",
        severity: sev === "MODERATE" ? "MEDIUM" : SEVERITY_RANK[sev] !== undefined ? sev : "UNKNOWN",
        summary: adv.title || "",
        fixed_versions: adv.affectedVersions ? [adv.affectedVersions] : [],
        source: "packagist",
      });
    }
  }
  return out;
}

function classifyTriageHint(summary, details = "") {
  const text = `${summary || ""} ${details || ""}`;
  return PATTERN_TRIAGE_RE.test(text) ? "INVESTIGATE_PATTERN_OR_CONFIG" : "VERSION_BUMP_OR_LIVE_AUDIT";
}

function normalizeGhSeverity(sev) {
  const upper = String(sev || "UNKNOWN").toUpperCase();
  if (upper === "MODERATE") return "MEDIUM";
  return SEVERITY_RANK[upper] !== undefined ? upper : "UNKNOWN";
}

async function queryGithubRepoAdvisories(repos, cutoffMs) {
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "sevia-advisory-radar/1.0",
  };
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }
  const byRepo = new Map();
  const warnings = [];
  for (let idx = 0; idx < repos.length; idx++) {
    const repo = repos[idx];
    try {
      const items = [];
      let nextUrl = `https://api.github.com/repos/${repo}/security-advisories?per_page=100`;
      let page = 0;
      while (nextUrl && page < MAX_GITHUB_PAGES) {
        page++;
        const { data, headers: resHeaders } = await fetchJsonWithMeta(nextUrl, { headers });
        if (!Array.isArray(data) || data.length === 0) break;
        let sawOlderThanCutoff = false;
        for (const adv of data) {
          const pubMs = Date.parse(adv.published_at || "");
          if (Number.isNaN(pubMs)) continue;
          if (pubMs < cutoffMs) {
            sawOlderThanCutoff = true;
            continue;
          }
          const firstVuln = Array.isArray(adv.vulnerabilities) ? adv.vulnerabilities[0] : null;
          const fixed = [];
          for (const v of adv.vulnerabilities || []) {
            if (v.patched_versions) fixed.push(v.patched_versions);
          }
          items.push({
            id: adv.cve_id || adv.ghsa_id,
            osv_id: adv.ghsa_id || null,
            aliases: [adv.cve_id, adv.ghsa_id].filter(Boolean),
            package: firstVuln?.package?.name || repo,
            ecosystem: firstVuln?.package?.ecosystem || "GitHub",
            role: "repo",
            published: (adv.published_at || "").slice(0, 10),
            severity: normalizeGhSeverity(adv.severity),
            fixed_versions: [...new Set(fixed)].slice(0, 4),
            summary: String(adv.summary || "").trim().slice(0, 180),
            details: String(adv.description || ""),
            source: "github_repo",
          });
        }
        if (sawOlderThanCutoff) break;
        nextUrl = parseNextLinkHeader(resHeaders.get("link"), "https://api.github.com");
      }
      byRepo.set(repo, items);
    } catch (err) {
      const isPrimaryRateLimit =
        err?.httpStatus === 403 &&
        (err?.rateLimitRemaining === "0" || (!process.env.GITHUB_TOKEN && !err?.retryAfter));
      if (isPrimaryRateLimit) {
        const skipped = repos.length - idx - 1;
        const tokenHint = process.env.GITHUB_TOKEN
          ? "GitHub API rate limit exhausted."
          : "Set GITHUB_TOKEN to raise the GitHub API rate limit from 60/hr to 5,000/hr.";
        warnings.push(
          `github_repo(${repo}): ${formatFetchError(err)}; bailing out early (${skipped} remaining repo(s) skipped). ${tokenHint}`
        );
        break;
      }
      warnings.push(`github_repo(${repo}): ${formatFetchError(err)}`);
    }
  }
  return { byRepo, warnings };
}

function extractNvdSeverity(cveObj) {
  const m = cveObj.metrics || {};
  const metricEntry =
    m.cvssMetricV40?.[0]?.cvssData ||
    m.cvssMetricV31?.[0]?.cvssData ||
    m.cvssMetricV30?.[0]?.cvssData;
  if (metricEntry?.baseSeverity) {
    return normalizeGhSeverity(metricEntry.baseSeverity);
  }
  const score = Number(metricEntry?.baseScore);
  if (!Number.isNaN(score) && score > 0) {
    if (score >= 9.0) return "CRITICAL";
    if (score >= 7.0) return "HIGH";
    if (score >= 4.0) return "MEDIUM";
    return "LOW";
  }
  return "UNKNOWN";
}

function buildNvdDateSlices(cutoffMs, nowMs) {
  const maxSliceMs = 115 * 86400 * 1000; // NVD 2.0 enforces <= 120 days per request
  const slices = [];
  let start = cutoffMs;
  while (start < nowMs) {
    const end = Math.min(nowMs, start + maxSliceMs);
    slices.push({
      start: new Date(start).toISOString().replace(/\.\d+Z$/, ".000"),
      end: new Date(end).toISOString().replace(/\.\d+Z$/, ".000"),
    });
    start = end + 1000;
  }
  return slices;
}

function nvdProbeKey(probe) {
  const cpes = Array.isArray(probe.cpePrefixes) ? probe.cpePrefixes.join(",") : "";
  return `${probe.keyword}::${probe.pkg}::${cpes}::${probe.matchRe ? probe.matchRe.source : ""}`;
}

export function extractCveCpeCriteria(cveObj) {
  const criteria = [];
  for (const cfg of cveObj?.configurations || []) {
    for (const node of cfg?.nodes || []) {
      for (const m of node?.cpeMatch || []) {
        if (m?.vulnerable === false) continue;
        if (typeof m?.criteria === "string" && m.criteria.length > 0) {
          criteria.push(m.criteria.toLowerCase());
        }
      }
    }
  }
  return criteria;
}

export function matchesNvdProbe(cveObj, probe) {
  const desc = (cveObj?.descriptions || []).find((d) => d.lang === "en")?.value || "";
  const cpePrefixes = Array.isArray(probe?.cpePrefixes) ? probe.cpePrefixes : [];
  if (cpePrefixes.length > 0) {
    const cpes = extractCveCpeCriteria(cveObj);
    if (cpes.length > 0) {
      return cpes.some((c) => cpePrefixes.some((pref) => c.startsWith(pref.toLowerCase())));
    }
  }
  if (probe?.matchRe) {
    return probe.matchRe.test(desc);
  }
  return desc.toLowerCase().includes(String(probe?.keyword || "").toLowerCase());
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function skillMentionsToken(skillText, token) {
  if (!token) return false;
  return new RegExp(`(?<![A-Za-z0-9-])${escapeRegex(token)}(?![A-Za-z0-9-])`, "i").test(skillText);
}

async function queryNvdProbes(probes, cutoffMs) {
  const byKey = new Map();
  const warnings = [];
  if (probes.length === 0) return { byKey, warnings };

  const headers = { "User-Agent": "sevia-advisory-radar/1.0" };
  if (process.env.NVD_API_KEY) headers.apiKey = process.env.NVD_API_KEY;
  const slices = buildNvdDateSlices(cutoffMs, Date.now());
  // NVD public rate limit is 5 requests per 30s without an API key
  const delayMs = process.env.NVD_API_KEY ? 250 : 6200;

  let reqCount = 0;
  for (const probe of probes) {
    const collected = [];
    const seenCve = new Set();
    for (const slice of slices) {
      let startIndex = 0;
      let page = 0;
      const resultsPerPage = 100;
      while (page < MAX_NVD_PAGES) {
        if (reqCount > 0) await new Promise((r) => setTimeout(r, delayMs));
        reqCount++;
        page++;
        const url =
          `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(probe.keyword)}` +
          `&pubStartDate=${encodeURIComponent(slice.start)}&pubEndDate=${encodeURIComponent(slice.end)}` +
          `&resultsPerPage=${resultsPerPage}&startIndex=${startIndex}`;
        try {
          const data = await fetchJson(url, { headers, timeoutMs: 35000, maxAttempts: 3 });
          const vulns = Array.isArray(data.vulnerabilities) ? data.vulnerabilities : [];
          for (const entry of vulns) {
            const cve = entry.cve;
            if (!cve?.id || seenCve.has(cve.id)) continue;
            if (!matchesNvdProbe(cve, probe)) continue;
            const desc = (cve.descriptions || []).find((d) => d.lang === "en")?.value || "";
            seenCve.add(cve.id);
            collected.push({
              id: cve.id,
              osv_id: null,
              aliases: [cve.id],
              package: probe.pkg,
              ecosystem: probe.ecosystem,
              role: "plugin",
              published: (cve.published || "").slice(0, 10),
              severity: extractNvdSeverity(cve),
              fixed_versions: [],
              summary: desc.trim().slice(0, 180),
              details: desc,
              source: "nvd",
            });
          }
          const totalResults = Number(data.totalResults) || 0;
          const step = Number(data.resultsPerPage) || vulns.length || resultsPerPage;
          startIndex += step;
          if (vulns.length === 0 || startIndex >= totalResults) break;
        } catch (err) {
          warnings.push(`nvd(${probe.keyword}): ${formatFetchError(err)}`);
          break;
        }
      }
    }
    byKey.set(nvdProbeKey(probe), collected);
  }
  return { byKey, warnings };
}

const CISA_KEV_URLS = [
  "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
];

async function queryCisaKev() {
  const byCve = new Map();
  const errors = [];
  for (const url of CISA_KEV_URLS) {
    try {
      const data = await fetchJson(url, {
        headers: { "User-Agent": "sevia-advisory-radar/1.0", Accept: "application/json" },
      });
      if (!data || !Array.isArray(data.vulnerabilities)) {
        errors.push(`${url}: unexpected payload`);
        continue;
      }
      for (const v of data.vulnerabilities) {
        const id = String(v?.cveID || "").trim().toUpperCase();
        if (!id) continue;
        byCve.set(id, {
          dateAdded: v.dateAdded || null,
          dueDate: v.dueDate || null,
          knownRansomwareCampaignUse: v.knownRansomwareCampaignUse || null,
        });
      }
      return {
        byCve,
        catalogVersion: data.catalogVersion || null,
        warnings: [],
      };
    } catch (err) {
      errors.push(`${url}: ${formatFetchError(err)}`);
    }
  }
  return {
    byCve,
    catalogVersion: null,
    warnings: [`cisa_kev: ${errors.join(" | ")}`],
  };
}

async function runRadar(opts) {
  const targetPlatforms = opts.platform === "all" ? VALID_PLATFORMS : [opts.platform];
  const cutoffDate = new Date(Date.now() - opts.days * 86400 * 1000);
  const cutoffMs = cutoffDate.getTime();
  const minRank = SEVERITY_RANK[opts.minSeverity] ?? 2;
  const warnings = [];

  // Deduplicate watched packages across selected platforms before querying OSV
  const uniquePkgMap = new Map();
  const uniqueRepos = new Set();
  const uniqueNvdMap = new Map();
  for (const platform of targetPlatforms) {
    for (const item of WATCHLIST[platform]) {
      const key = `${item.ecosystem}:${item.name.toLowerCase()}`;
      if (!uniquePkgMap.has(key)) {
        uniquePkgMap.set(key, { ...item, platforms: new Set([platform]) });
      } else {
        uniquePkgMap.get(key).platforms.add(platform);
      }
    }
    for (const repo of REPO_WATCHLIST[platform] || []) uniqueRepos.add(repo);
    for (const probe of NVD_WATCHLIST[platform] || []) {
      const pKey = nvdProbeKey(probe);
      if (!uniqueNvdMap.has(pKey)) uniqueNvdMap.set(pKey, probe);
    }
  }
  const uniquePackages = [...uniquePkgMap.values()];

  const batchResults = await queryOsvBatch(uniquePackages);
  const candidateIds = new Set();
  const pkgToCandidateIds = new Map();

  for (const { pkg, vulns } of batchResults) {
    const key = `${pkg.ecosystem}:${pkg.name.toLowerCase()}`;
    const recent = [];
    for (const v of vulns) {
      const modMs = Date.parse(v.modified || "");
      if (!Number.isNaN(modMs) && modMs >= cutoffMs) {
        candidateIds.add(v.id);
        recent.push(v.id);
      }
    }
    pkgToCandidateIds.set(key, recent);
  }

  const packagistPkgs = uniquePackages.filter((p) => p.ecosystem === "Packagist").map((p) => p.name);
  const [vulnDetails, packagistExtra, ghRepoRes, nvdRes, kevRes] = await Promise.all([
    fetchVulnsWithConcurrency([...candidateIds], 8),
    queryPackagistAdvisories(packagistPkgs, cutoffMs).catch((err) => {
      warnings.push(`packagist: ${formatFetchError(err)}`);
      return [];
    }),
    opts.noGithub
      ? Promise.resolve({ byRepo: new Map(), warnings: [] })
      : queryGithubRepoAdvisories([...uniqueRepos], cutoffMs),
    opts.noNvd
      ? Promise.resolve({ byKey: new Map(), warnings: [] })
      : queryNvdProbes([...uniqueNvdMap.values()], cutoffMs),
    opts.noKev
      ? Promise.resolve({ byCve: new Map(), catalogVersion: null, warnings: [] })
      : queryCisaKev(),
  ]);
  warnings.push(...ghRepoRes.warnings, ...nvdRes.warnings, ...kevRes.warnings);

  const skillTextByPlatform = {};
  for (const platform of targetPlatforms) {
    skillTextByPlatform[platform] = collectSkillCorpusText(SKILL_DIRS[platform]);
  }
  const triagedRegistry = loadTriagedAdvisories();
  if (!triagedRegistry.valid) {
    warnings.push(...triagedRegistry.errors);
  }
  const kevOverrides = [];

  const byPlatform = {};
  for (const platform of targetPlatforms) {
    const skillText = skillTextByPlatform[platform];
    const items = [];
    const seenIds = new Set();

    const tryAdd = (entry) => {
      const rank = SEVERITY_RANK[entry.severity] ?? 0;
      if (rank > 0 && rank < minRank) return;
      const dedupeTokens = entry.aliases.length > 0 ? entry.aliases : [entry.id];
      if (dedupeTokens.some((tok) => seenIds.has(tok.toUpperCase()))) return;
      for (const tok of dedupeTokens) seenIds.add(tok.toUpperCase());

      let kevHit = null;
      for (const tok of dedupeTokens) {
        const hit = kevRes.byCve.get(tok.toUpperCase());
        if (hit) {
          kevHit = hit;
          break;
        }
      }
      const inKev = Boolean(kevHit);

      const covered = dedupeTokens.some((tok) => skillMentionsToken(skillText, tok));
      const triageState = resolveTriageStatus(dedupeTokens, platform, inKev, triagedRegistry.byId);
      if (triageState.overriddenByKev) {
        kevOverrides.push({
          id: entry.id,
          platform,
          disposition: triageState.entry.disposition,
          message: `kev_override(${entry.id}): triaged advisory entered CISA KEV and cannot be suppressed`,
        });
      }
      if (opts.uncoveredOnly && (covered || triageState.triaged)) return;

      items.push({
        id: entry.id,
        osv_id: entry.osv_id,
        aliases: dedupeTokens,
        package: entry.package,
        ecosystem: entry.ecosystem,
        role: entry.role,
        published: entry.published,
        severity: entry.severity,
        in_kev: inKev,
        kev_date_added: kevHit ? kevHit.dateAdded : null,
        kev_due_date: kevHit ? kevHit.dueDate : null,
        fixed_versions: entry.fixed_versions,
        summary: entry.summary,
        covered_in_skill: covered,
        triaged: triageState.triaged,
        triaged_disposition: triageState.triaged ? triageState.entry.disposition : null,
        triaged_reason: triageState.triaged ? triageState.entry.reason : null,
        triaged_overridden_by_kev: triageState.overriddenByKev,
        triage_hint: classifyTriageHint(entry.summary, entry.details),
        source: entry.source,
      });
    };

    for (const item of WATCHLIST[platform]) {
      const pkgKey = `${item.ecosystem}:${item.name.toLowerCase()}`;
      const ids = pkgToCandidateIds.get(pkgKey) || [];
      for (const id of ids) {
        const v = vulnDetails.get(id);
        if (!v || v._error || v.withdrawn) continue;
        const pubMs = Date.parse(v.published || "");
        if (Number.isNaN(pubMs) || pubMs < cutoffMs) continue;
        if (!vulnAffectsExactPackage(v, item.name, item.ecosystem)) continue;

        const allIds = [...new Set([v.id, ...(v.aliases || [])].filter(Boolean))];
        const cve = allIds.find((x) => /^CVE-/i.test(x)) || null;
        tryAdd({
          id: cve || v.id,
          osv_id: v.id,
          aliases: allIds,
          package: item.name,
          ecosystem: item.ecosystem,
          role: item.role,
          published: (v.published || "").slice(0, 10),
          severity: normalizeSeverity(v),
          fixed_versions: extractFixedVersions(v, item.name, item.ecosystem),
          summary: (v.summary || v.details?.split("\n")[0] || "").trim().slice(0, 180),
          details: v.details || "",
          source: "osv",
        });
      }
    }

    if (platform === "web") {
      for (const padv of packagistExtra) {
        tryAdd({
          id: padv.id,
          osv_id: null,
          aliases: padv.aliases,
          package: padv.package,
          ecosystem: padv.ecosystem,
          role: WATCHLIST.web.find((w) => w.name === padv.package)?.role || "plugin",
          published: (padv.published || "").slice(0, 10),
          severity: padv.severity,
          fixed_versions: padv.fixed_versions,
          summary: padv.summary.slice(0, 180),
          details: "",
          source: "packagist",
        });
      }
    }

    for (const repo of REPO_WATCHLIST[platform] || []) {
      for (const adv of ghRepoRes.byRepo.get(repo) || []) {
        tryAdd(adv);
      }
    }

    for (const probe of NVD_WATCHLIST[platform] || []) {
      for (const adv of nvdRes.byKey.get(nvdProbeKey(probe)) || []) {
        tryAdd(adv);
      }
    }

    items.sort((a, b) => {
      const kDiff = Number(b.in_kev) - Number(a.in_kev);
      if (kDiff !== 0) return kDiff;
      const rDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
      if (rDiff !== 0) return rDiff;
      return b.published.localeCompare(a.published);
    });

    const coveredCount = items.filter((x) => x.covered_in_skill).length;
    const triagedCount = items.filter((x) => !x.covered_in_skill && x.triaged && !x.in_kev).length;
    const uncovered = items.filter((x) => !x.covered_in_skill && !(x.triaged && !x.in_kev));
    byPlatform[platform] = {
      watched_packages: WATCHLIST[platform].length,
      watched_repos: (REPO_WATCHLIST[platform] || []).length,
      watched_nvd_probes: (NVD_WATCHLIST[platform] || []).length,
      total_advisories: items.length,
      kev_count: items.filter((x) => x.in_kev).length,
      uncovered_kev_count: uncovered.filter((x) => x.in_kev).length,
      covered_count: coveredCount,
      triaged_count: triagedCount,
      uncovered_count: uncovered.length,
      investigate_pattern_count: uncovered.filter((x) => x.triage_hint === "INVESTIGATE_PATTERN_OR_CONFIG").length,
      advisories: items,
    };
  }

  return {
    radar: "sevia-multi-platform-advisory-radar-v1",
    generated_at: new Date().toISOString(),
    window_days: opts.days,
    cutoff_date: cutoffDate.toISOString().slice(0, 10),
    min_severity: opts.minSeverity,
    sources: [
      "osv",
      "packagist",
      ...(opts.noGithub ? [] : ["github_repo"]),
      ...(opts.noNvd ? [] : ["nvd"]),
      ...(opts.noKev ? [] : ["cisa_kev"]),
    ],
    kev_catalog_version: kevRes.catalogVersion,
    kev_overrides: kevOverrides,
    warnings,
    platforms: byPlatform,
  };
}

function formatTextReport(report) {
  const lines = [];
  const kevLabel = report.kev_catalog_version ? `, KEV: ${report.kev_catalog_version}` : "";
  lines.push(
    `sevia Advisory Radar (window: last ${report.window_days}d since ${report.cutoff_date}, min severity: ${report.min_severity}, sources: ${report.sources.join("+")}${kevLabel})`
  );
  if (Array.isArray(report.kev_overrides) && report.kev_overrides.length > 0) {
    lines.push(
      `KEV Overrides (${report.kev_overrides.length}): ${report.kev_overrides.map((k) => k.id).join(", ")}`
    );
  }
  if (report.warnings.length > 0) {
    lines.push(`Warnings (${report.warnings.length}): ${report.warnings.slice(0, 4).join(" | ")}`);
  }
  for (const [platform, data] of Object.entries(report.platforms)) {
    lines.push("");
    lines.push(
      `=== ${platform.toUpperCase()} (${data.watched_packages} pkgs, ${data.watched_repos} repos, ${data.watched_nvd_probes} nvd | ${data.total_advisories} advisories | ${data.kev_count} KEV | ${data.covered_count} covered | ${data.triaged_count || 0} triaged | ${data.uncovered_count} uncovered | ${data.investigate_pattern_count} pattern/config leads) ===`
    );
    if (data.advisories.length === 0) {
      lines.push("  (no matching advisories)");
      continue;
    }
    for (const a of data.advisories) {
      const cov = a.covered_in_skill
        ? "COVERED"
        : a.triaged && !a.in_kev
          ? "TRIAGED"
          : a.triage_hint === "INVESTIGATE_PATTERN_OR_CONFIG"
            ? "LEAD"
            : "BUMP";
      const kevTag = a.in_kev ? "[KEV] " : "";
      const fix = a.fixed_versions.length > 0 ? ` fix:${a.fixed_versions.slice(0, 2).join(",")}` : "";
      lines.push(
        `  ${kevTag}[${cov}] ${a.severity.padEnd(8)} ${a.published} ${a.id} [${a.source}] (${a.ecosystem}:${a.package}${fix}) - ${a.summary}`
      );
    }
  }
  return lines.join("\n");
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.checkWatchlist) {
    const res = validateWatchlist();
    console.log(JSON.stringify(res, null, 2));
    if (!res.valid) process.exit(1);
    return;
  }

  try {
    const report = await runRadar(opts);
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatTextReport(report));
    }
  } catch (err) {
    console.error(`Advisory radar error: ${err.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
