/**
 * Zero-dependency SHA-256 content integrity helpers for sevia CLI and installed skills.
 * Normalizes CRLF -> LF for UTF-8 text files so digests stay identical across Windows, macOS, and Linux.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { OWNERSHIP_MARKER } from "./targets.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_PKG_ROOT = path.resolve(__dirname, "..");
export const INTEGRITY_ALGORITHM = "sha256";
export const LINE_ENDING_NORMALIZATION = "lf";

const MAX_HASH_FILE_BYTES = 4 * 1024 * 1024;
const MAX_MARKER_BYTES = 512 * 1024;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const DEFAULT_IGNORE_FILES = new Set([".DS_Store", "Thumbs.db"]);
const RELEASE_HASHES_REL = path.join("cli", "release-hashes.json");
const releaseHashesCache = new Map();

export function computeDirectoryTreeDigest(fileHashes) {
  const keys = Object.keys(fileHashes).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const payload = keys.map((k) => `${k}\0${fileHashes[k]}\n`).join("");
  return crypto.createHash(INTEGRITY_ALGORITHM).update(payload, "utf8").digest("hex");
}

export function loadReleaseHashes(pkgRoot = DEFAULT_PKG_ROOT) {
  const resolvedRoot = path.resolve(pkgRoot);
  const manifestPath = path.join(resolvedRoot, RELEASE_HASHES_REL);
  let st = null;
  try {
    st = fs.lstatSync(manifestPath);
  } catch {
    return Object.create(null);
  }
  if (!st.isFile() || st.isSymbolicLink() || st.size > MAX_MARKER_BYTES) {
    return Object.create(null);
  }
  const cacheKey = `${manifestPath}:${st.size}:${st.mtimeMs}`;
  if (releaseHashesCache.has(cacheKey)) {
    return releaseHashesCache.get(cacheKey);
  }
  let parsed = null;
  try {
    parsed = JSON.parse(fs.readFileSync(manifestPath, "utf8").replace(/^\uFEFF/, ""));
  } catch {
    return Object.create(null);
  }
  if (
    !parsed ||
    typeof parsed !== "object" ||
    parsed.schema_version !== 1 ||
    parsed.algorithm !== INTEGRITY_ALGORITHM ||
    !parsed.releases ||
    typeof parsed.releases !== "object" ||
    Array.isArray(parsed.releases)
  ) {
    return Object.create(null);
  }
  const out = Object.create(null);
  for (const [ver, skillsMap] of Object.entries(parsed.releases)) {
    if (!skillsMap || typeof skillsMap !== "object" || Array.isArray(skillsMap)) continue;
    const cleanSkills = Object.create(null);
    let count = 0;
    for (const [skillDir, digest] of Object.entries(skillsMap)) {
      if (typeof digest === "string" && SHA256_HEX_RE.test(digest)) {
        cleanSkills[skillDir] = digest;
        count++;
      }
    }
    if (count > 0) out[ver] = cleanSkills;
  }
  releaseHashesCache.set(cacheKey, out);
  return out;
}

export function matchKnownReleaseTree(
  skillDirName,
  actualHashes,
  { expectedVersion = null, releaseHashes = null, pkgRoot = DEFAULT_PKG_ROOT } = {}
) {
  const releases = releaseHashes || loadReleaseHashes(pkgRoot);
  const treeDigest = computeDirectoryTreeDigest(actualHashes);
  if (expectedVersion) {
    if (
      Object.hasOwn(releases, expectedVersion) &&
      Object.hasOwn(releases[expectedVersion], skillDirName) &&
      releases[expectedVersion][skillDirName] === treeDigest
    ) {
      return { matched: true, version: expectedVersion, tree_digest: treeDigest };
    }
    return { matched: false, version: null, tree_digest: treeDigest };
  }
  const versions = Object.keys(releases).reverse();
  for (const ver of versions) {
    if (Object.hasOwn(releases[ver], skillDirName) && releases[ver][skillDirName] === treeDigest) {
      return { matched: true, version: ver, tree_digest: treeDigest };
    }
  }
  return { matched: false, version: null, tree_digest: treeDigest };
}

export function canonicalizeBufferForHash(buf) {
  if (buf.includes(0)) return buf;
  const text = buf.toString("utf8");
  if (!text.includes("\r\n")) return buf;
  return Buffer.from(text.replace(/\r\n/g, "\n"), "utf8");
}

export function hashFileCanonical(filePath) {
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing to hash symbolic link: ${filePath}`);
  }
  if (!st.isFile()) {
    throw new Error(`Expected regular file for hashing: ${filePath}`);
  }
  if (st.size > MAX_HASH_FILE_BYTES) {
    throw new Error(`File exceeds maximum hash size (${MAX_HASH_FILE_BYTES} bytes): ${filePath}`);
  }
  const raw = fs.readFileSync(filePath);
  const canonical = canonicalizeBufferForHash(raw);
  return crypto.createHash(INTEGRITY_ALGORITHM).update(canonical).digest("hex");
}

export function collectDirectoryHashes(rootDir, { relPrefix = "", ignoreNames = DEFAULT_IGNORE_FILES } = {}) {
  const resolvedRoot = path.resolve(rootDir);
  const rootStat = fs.lstatSync(resolvedRoot);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error(`Expected regular directory for hashing: ${resolvedRoot}`);
  }

  const entries = [];
  function walk(dir, relBase) {
    const dirents = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const d of dirents) {
      const full = path.join(dir, d.name);
      const rel = relBase ? `${relBase}/${d.name}` : d.name;
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing to follow symbolic link inside hashed directory: ${rel}`);
      }
      if (st.isFile()) {
        if (relBase === "" && d.name === OWNERSHIP_MARKER) continue;
        if (ignoreNames.has(d.name)) continue;
        const key = relPrefix ? `${relPrefix}/${rel}` : rel;
        entries.push([key, hashFileCanonical(full)]);
      } else if (st.isDirectory()) {
        walk(full, rel);
      }
    }
  }

  walk(resolvedRoot, "");
  entries.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const out = Object.create(null);
  for (const [key, digest] of entries) {
    out[key] = digest;
  }
  return out;
}

export function compareHashMaps(expectedMap, actualMap) {
  const modified = [];
  const missing = [];
  const unexpected = [];

  for (const [rel, expectedHash] of Object.entries(expectedMap)) {
    if (!Object.hasOwn(actualMap, rel)) {
      missing.push(rel);
    } else if (actualMap[rel] !== expectedHash) {
      modified.push(rel);
    }
  }
  for (const rel of Object.keys(actualMap)) {
    if (!Object.hasOwn(expectedMap, rel)) {
      unexpected.push(rel);
    }
  }

  modified.sort();
  missing.sort();
  unexpected.sort();
  return {
    ok: modified.length === 0 && missing.length === 0 && unexpected.length === 0,
    modified,
    missing,
    unexpected,
  };
}

export function getBundledSkillHashes(skillKey, pkgRoot = DEFAULT_PKG_ROOT) {
  const skillSrc = path.join(path.resolve(pkgRoot), "skills", skillKey);
  try {
    if (!fs.existsSync(skillSrc)) {
      return { ok: false, files: null, error: `Bundled skill folder not found: ${skillKey}` };
    }
    const files = collectDirectoryHashes(skillSrc);
    if (Object.keys(files).length === 0) {
      return { ok: false, files: null, error: `Bundled skill folder is empty: ${skillKey}` };
    }
    return { ok: true, files, error: null };
  } catch (err) {
    return { ok: false, files: null, error: err.message };
  }
}

export function verifyInstalledSkillIntegrity(skillDir, skillKey, { pkgRoot = DEFAULT_PKG_ROOT, pkgVersion = null } = {}) {
  try {
    const dirStat = fs.lstatSync(skillDir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      return {
        status: "tampered",
        installed_version: null,
        expected_version: pkgVersion,
        bundled_checked: false,
        reason: "symlink_or_non_directory_skill_dir",
        modified: [],
        missing: [],
        unexpected: [],
        file_count: 0,
      };
    }
  } catch {
    return {
      status: "tampered",
      installed_version: null,
      expected_version: pkgVersion,
      bundled_checked: false,
      reason: "unreadable_skill_dir",
      modified: [],
      missing: [],
      unexpected: [],
      file_count: 0,
    };
  }

  const markerPath = path.join(skillDir, OWNERSHIP_MARKER);
  let markerStat = null;
  try {
    markerStat = fs.lstatSync(markerPath);
  } catch (err) {
    if (!err || err.code !== "ENOENT") {
      return {
        status: "tampered",
        installed_version: null,
        expected_version: pkgVersion,
        bundled_checked: false,
        reason: "unreadable_marker",
        modified: [],
        missing: [],
        unexpected: [],
        file_count: 0,
      };
    }
  }

  if (!markerStat) {
    return {
      status: "untracked",
      installed_version: null,
      expected_version: pkgVersion,
      bundled_checked: false,
      reason: "no_marker",
      modified: [],
      missing: [],
      unexpected: [],
      file_count: 0,
    };
  }

  if (markerStat.isSymbolicLink() || !markerStat.isFile() || markerStat.size > MAX_MARKER_BYTES) {
    return {
      status: "tampered",
      installed_version: null,
      expected_version: pkgVersion,
      bundled_checked: false,
      reason: "invalid_or_symlink_marker",
      modified: [],
      missing: [],
      unexpected: [],
      file_count: 0,
    };
  }

  let marker = null;
  try {
    marker = JSON.parse(fs.readFileSync(markerPath, "utf8").replace(/^\uFEFF/, ""));
  } catch {
    return {
      status: "tampered",
      installed_version: null,
      expected_version: pkgVersion,
      bundled_checked: false,
      reason: "corrupted_marker_json",
      modified: [],
      missing: [],
      unexpected: [],
      file_count: 0,
    };
  }

  if (!marker || typeof marker !== "object" || Array.isArray(marker) || marker.managed_by !== "sevia") {
    return {
      status: "tampered",
      installed_version: null,
      expected_version: pkgVersion,
      bundled_checked: false,
      reason: "invalid_marker_metadata",
      modified: [],
      missing: [],
      unexpected: [],
      file_count: 0,
    };
  }

  if (typeof marker.skill === "string" && marker.skill !== skillKey) {
    return {
      status: "tampered",
      installed_version: typeof marker.version === "string" ? marker.version : null,
      expected_version: pkgVersion,
      bundled_checked: false,
      reason: "marker_skill_mismatch",
      modified: [],
      missing: [],
      unexpected: [],
      file_count: 0,
    };
  }

  const installedVersion = typeof marker.version === "string" ? marker.version : null;
  if (marker.files === undefined) {
    let actualNoHash;
    try {
      actualNoHash = collectDirectoryHashes(skillDir);
    } catch (err) {
      return {
        status: "tampered",
        installed_version: installedVersion,
        expected_version: pkgVersion,
        bundled_checked: false,
        reason: err.message,
        modified: [],
        missing: [],
        unexpected: [],
        file_count: 0,
      };
    }
    if (installedVersion && Object.keys(actualNoHash).length > 0) {
      const known = matchKnownReleaseTree(skillKey, actualNoHash, {
        expectedVersion: installedVersion,
        pkgRoot,
      });
      if (known.matched) {
        return {
          status: "verified_previous_release",
          installed_version: installedVersion,
          expected_version: pkgVersion,
          matched_release: known.version,
          bundled_checked: false,
          reason: "verified_previous_release",
          modified: [],
          missing: [],
          unexpected: [],
          file_count: Object.keys(actualNoHash).length,
        };
      }
    }
    return {
      status: "untracked",
      installed_version: installedVersion,
      expected_version: pkgVersion,
      bundled_checked: false,
      reason: "legacy_marker_no_hashes",
      modified: [],
      missing: [],
      unexpected: [],
      file_count: Object.keys(actualNoHash).length,
    };
  }

  const recordedFiles = marker.files;
  const hasRecordedMap =
    recordedFiles &&
    typeof recordedFiles === "object" &&
    !Array.isArray(recordedFiles) &&
    Object.keys(recordedFiles).length > 0 &&
    Object.values(recordedFiles).every((v) => typeof v === "string" && SHA256_HEX_RE.test(v));

  if (!hasRecordedMap) {
    return {
      status: "tampered",
      installed_version: installedVersion,
      expected_version: pkgVersion,
      bundled_checked: false,
      reason: "corrupted_marker_hashes",
      modified: [],
      missing: [],
      unexpected: [],
      file_count: 0,
    };
  }

  let actual;
  try {
    actual = collectDirectoryHashes(skillDir);
  } catch (err) {
    return {
      status: "tampered",
      installed_version: installedVersion,
      expected_version: pkgVersion,
      bundled_checked: false,
      reason: err.message,
      modified: [],
      missing: [],
      unexpected: [],
      file_count: 0,
    };
  }

  const markerDiff = compareHashMaps(recordedFiles, actual);
  const modifiedSet = new Set(markerDiff.modified);
  const missingSet = new Set(markerDiff.missing);
  const unexpectedSet = new Set(markerDiff.unexpected);

  // Cross-check live against the running package's pristine skills/<skillKey>/ when versions match.
  // When installedVersion differs from pkgVersion, check the canonical tree digest against published
  // release hashes (never trusting self-recorded marker.files alone, so co-tampering still fails closed).
  let bundledChecked = false;
  if (pkgVersion) {
    if (installedVersion !== pkgVersion) {
      const hasMarkerDrift = modifiedSet.size > 0 || missingSet.size > 0 || unexpectedSet.size > 0;
      if (!hasMarkerDrift && installedVersion) {
        const known = matchKnownReleaseTree(skillKey, actual, {
          expectedVersion: installedVersion,
          pkgRoot,
        });
        if (known.matched) {
          return {
            status: "verified_previous_release",
            installed_version: installedVersion,
            expected_version: pkgVersion,
            matched_release: known.version,
            bundled_checked: false,
            reason: "verified_previous_release",
            modified: [],
            missing: [],
            unexpected: [],
            file_count: Object.keys(actual).length,
          };
        }
      }
      return {
        status: hasMarkerDrift ? "tampered" : "version_mismatch",
        installed_version: installedVersion,
        expected_version: pkgVersion,
        bundled_checked: false,
        reason: hasMarkerDrift ? "integrity_mismatch" : "version_mismatch_unverified_against_package",
        modified: [...modifiedSet].sort(),
        missing: [...missingSet].sort(),
        unexpected: [...unexpectedSet].sort(),
        file_count: Object.keys(actual).length,
      };
    }
    const bundled = getBundledSkillHashes(skillKey, pkgRoot);
    if (!bundled.ok) {
      return {
        status: "tampered",
        installed_version: installedVersion,
        expected_version: pkgVersion,
        bundled_checked: false,
        reason: bundled.error || "bundled_reference_unavailable",
        modified: [...modifiedSet].sort(),
        missing: [...missingSet].sort(),
        unexpected: [...unexpectedSet].sort(),
        file_count: Object.keys(actual).length,
      };
    }
    bundledChecked = true;
    const bundledDiff = compareHashMaps(bundled.files, actual);
    for (const f of bundledDiff.modified) modifiedSet.add(f);
    for (const f of bundledDiff.missing) missingSet.add(f);
    for (const f of bundledDiff.unexpected) unexpectedSet.add(f);
  }

  const modified = [...modifiedSet].sort();
  const missing = [...missingSet].sort();
  const unexpected = [...unexpectedSet].sort();
  const clean = modified.length === 0 && missing.length === 0 && unexpected.length === 0;

  return {
    status: clean ? "verified" : "tampered",
    installed_version: installedVersion,
    expected_version: pkgVersion,
    bundled_checked: bundledChecked,
    reason: clean ? null : "integrity_mismatch",
    modified,
    missing,
    unexpected,
    file_count: Object.keys(actual).length,
  };
}

export function verifyLegacySkillIntegrity(legacyDir, legacyKey, { pkgRoot = DEFAULT_PKG_ROOT } = {}) {
  try {
    const dirStat = fs.lstatSync(legacyDir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      return {
        status: "tampered",
        installed_version: null,
        matched_release: null,
        reason: "symlink_or_non_directory_skill_dir",
        file_count: 0,
      };
    }
  } catch {
    return {
      status: "tampered",
      installed_version: null,
      matched_release: null,
      reason: "unreadable_skill_dir",
      file_count: 0,
    };
  }

  let installedVersion = null;
  const markerPath = path.join(legacyDir, OWNERSHIP_MARKER);
  let markerStat = null;
  try {
    markerStat = fs.lstatSync(markerPath);
  } catch (err) {
    if (!err || err.code !== "ENOENT") {
      return {
        status: "tampered",
        installed_version: null,
        matched_release: null,
        reason: "unreadable_marker",
        file_count: 0,
      };
    }
  }

  if (markerStat) {
    if (markerStat.isSymbolicLink() || !markerStat.isFile() || markerStat.size > MAX_MARKER_BYTES) {
      return {
        status: "tampered",
        installed_version: null,
        matched_release: null,
        reason: "invalid_or_symlink_marker",
        file_count: 0,
      };
    }
    let marker = null;
    try {
      marker = JSON.parse(fs.readFileSync(markerPath, "utf8").replace(/^\uFEFF/, ""));
    } catch {
      return {
        status: "tampered",
        installed_version: null,
        matched_release: null,
        reason: "corrupted_marker_json",
        file_count: 0,
      };
    }
    if (!marker || typeof marker !== "object" || Array.isArray(marker) || marker.managed_by !== "sevia") {
      return {
        status: "tampered",
        installed_version: null,
        matched_release: null,
        reason: "invalid_marker_metadata",
        file_count: 0,
      };
    }
    if (typeof marker.skill === "string" && marker.skill !== legacyKey) {
      return {
        status: "tampered",
        installed_version: typeof marker.version === "string" ? marker.version : null,
        matched_release: null,
        reason: "marker_skill_mismatch",
        file_count: 0,
      };
    }
    if (typeof marker.version === "string" && marker.version.trim()) {
      installedVersion = marker.version.trim();
    }
  }

  let actual;
  try {
    actual = collectDirectoryHashes(legacyDir);
  } catch (err) {
    return {
      status: "tampered",
      installed_version: installedVersion,
      matched_release: null,
      reason: err.message,
      file_count: 0,
    };
  }

  if (Object.keys(actual).length === 0) {
    return {
      status: "untracked",
      installed_version: installedVersion,
      matched_release: null,
      reason: "empty_legacy_dir",
      file_count: 0,
    };
  }

  const known = matchKnownReleaseTree(legacyKey, actual, {
    expectedVersion: installedVersion,
    pkgRoot,
  });
  if (known.matched) {
    return {
      status: "verified_previous_release",
      installed_version: installedVersion || known.version,
      matched_release: known.version,
      reason: "verified_previous_release",
      file_count: Object.keys(actual).length,
    };
  }

  return {
    status: "untracked",
    installed_version: installedVersion,
    matched_release: null,
    reason: installedVersion ? "legacy_release_modified_or_unknown" : "legacy_unverified_contents",
    file_count: Object.keys(actual).length,
  };
}
