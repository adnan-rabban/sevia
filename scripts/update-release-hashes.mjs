#!/usr/bin/env node
/**
 * Generate or verify cli/release-hashes.json containing canonical SHA-256 directory
 * tree digests for every published sevia git release tag (v1.0.0 .. latest tag).
 *
 * Dev-only maintainer script (excluded from npm package; zero runtime dependencies).
 *
 * Usage:
 *   node scripts/update-release-hashes.mjs            # regenerate cli/release-hashes.json from git tags
 *   node scripts/update-release-hashes.mjs --check    # verify cli/release-hashes.json matches git tags
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  INTEGRITY_ALGORITHM,
  LINE_ENDING_NORMALIZATION,
  canonicalizeBufferForHash,
  computeDirectoryTreeDigest,
} from "../cli/integrity.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const OUTPUT_PATH = path.join(ROOT, "cli", "release-hashes.json");

const SEMVER_TAG_RE = /^v(\d+)\.(\d+)\.(\d+)$/;
const IGNORE_FILENAMES = new Set([".DS_Store", "Thumbs.db"]);

function compareSemver(a, b) {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function readPackageVersion() {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
    return typeof pkg.version === "string" && /^\d+\.\d+\.\d+$/.test(pkg.version) ? pkg.version : null;
  } catch {
    return null;
  }
}

export function filterPriorReleaseTags(tags, currentVersion = null) {
  return tags
    .map((t) => String(t).trim())
    .filter((t) => SEMVER_TAG_RE.test(t))
    .filter((t) => !currentVersion || compareSemver(t.slice(1), currentVersion) < 0)
    .sort((a, b) => compareSemver(a.slice(1), b.slice(1)));
}

function listPublishedTags({ currentVersion = readPackageVersion(), includeCurrent = false } = {}) {
  const raw = execFileSync("git", ["tag", "--list", "v*"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  return filterPriorReleaseTags(
    raw.trim().split(/\r?\n/),
    includeCurrent ? null : currentVersion
  );
}

function computeTagSkillTreeDigests(tag) {
  const treeList = execFileSync("git", ["ls-tree", "-r", "--name-only", tag, "--", "skills"], {
    cwd: ROOT,
    encoding: "utf8",
  })
    .trim()
    .split(/\r?\n/)
    .filter(Boolean);

  const bySkill = Object.create(null);
  for (const gitPath of treeList) {
    const parts = gitPath.split("/");
    if (parts.length < 3 || parts[0] !== "skills") continue;
    const skillDir = parts[1];
    const rel = parts.slice(2).join("/");
    const base = parts[parts.length - 1];
    if (parts.length === 3 && base === ".sevia.json") continue;
    if (IGNORE_FILENAMES.has(base)) continue;

    const raw = execFileSync("git", ["show", `${tag}:${gitPath}`], {
      cwd: ROOT,
      maxBuffer: 16 * 1024 * 1024,
    });
    const canonical = canonicalizeBufferForHash(raw);
    const digest = crypto.createHash(INTEGRITY_ALGORITHM).update(canonical).digest("hex");
    if (!bySkill[skillDir]) bySkill[skillDir] = Object.create(null);
    bySkill[skillDir][rel] = digest;
  }

  const out = {};
  for (const skillDir of Object.keys(bySkill).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    out[skillDir] = computeDirectoryTreeDigest(bySkill[skillDir]);
  }
  return out;
}

function buildManifest({ includeCurrent = false } = {}) {
  const tags = listPublishedTags({ includeCurrent });
  const releases = {};
  for (const tag of tags) {
    const ver = tag.slice(1);
    const digests = computeTagSkillTreeDigests(tag);
    if (Object.keys(digests).length > 0) {
      releases[ver] = digests;
    }
  }
  return {
    schema_version: 1,
    algorithm: INTEGRITY_ALGORITHM,
    line_ending_normalization: LINE_ENDING_NORMALIZATION,
    tree_format: "sorted-posix-relpath-nul-file-sha256-lf",
    releases,
  };
}

function main() {
  const checkOnly = process.argv.includes("--check");
  const includeCurrent = process.argv.includes("--include-current");
  const manifest = buildManifest({ includeCurrent });
  const serialized = `${JSON.stringify(manifest, null, 2)}\n`;

  if (checkOnly) {
    if (!fs.existsSync(OUTPUT_PATH)) {
      console.error(`Missing ${path.relative(ROOT, OUTPUT_PATH)}. Run: node scripts/update-release-hashes.mjs`);
      process.exit(1);
    }
    const existing = fs.readFileSync(OUTPUT_PATH, "utf8").replace(/\r\n/g, "\n");
    if (existing !== serialized) {
      console.error(`${path.relative(ROOT, OUTPUT_PATH)} is out of sync with published prior git tags.`);
      process.exit(1);
    }
    console.log(
      JSON.stringify(
        {
          status: "ok",
          releases_verified: Object.keys(manifest.releases).length,
          bytes: Buffer.byteLength(serialized, "utf8"),
        },
        null,
        2
      )
    );
    return;
  }

  fs.writeFileSync(OUTPUT_PATH, serialized, "utf8");
  console.log(
    JSON.stringify(
      {
        status: "updated",
        output: path.relative(ROOT, OUTPUT_PATH).replace(/\\/g, "/"),
        releases: Object.keys(manifest.releases).length,
        bytes: Buffer.byteLength(serialized, "utf8"),
      },
      null,
      2
    )
  );
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
