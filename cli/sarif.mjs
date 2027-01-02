/**
 * Zero-dependency OASIS SARIF 2.1.0 serializer for sevia offline guards.
 * Conforms to OASIS SARIF 2.1.0 and GitHub Code Scanning ingestion limits
 * (<= 5,000 prioritized results/run, relative POSIX URIs, security-severity,
 * precision, security tag, and stable SHA-256 primaryLocationLineHash without
 * embedding raw secret/source snippets into SARIF output).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json";
export const SARIF_VERSION = "2.1.0";
export const GITHUB_MAX_RESULTS_PER_RUN = 5000;
const MAX_LINE_BYTES = 4096;
const MAX_FINGERPRINT_FILE_BYTES = 2 * 1024 * 1024;

const SKILL_NAME_BY_PLATFORM = {
  web: "sevia-web-security",
  mobile: "sevia-mobile-security",
  desktop: "sevia-desktop-security",
  cloud: "sevia-cloud-security",
  data: "sevia-data-security",
};

const HARDENING_DETECTOR_IDS = new Set([
  "rust_rustls_deprecated_ring",
  "rust_ffi_rustls_ring",
  "rust_desktop_rustls_ring",
  "tf_kms_rotation_or_kv_purge_disabled",
  "android_encrypted_prefs_deprecated",
  "flutter_deprecated_encrypted_prefs",
]);
const MEDIUM_PRECISION_DETECTOR_IDS = new Set([
  "iframe_sandbox_scripts_same_origin",
  "gha_pull_request_target",
  "rust_rustls_deprecated_ring",
  "rust_ffi_rustls_ring",
  "rust_desktop_rustls_ring",
  "dockerfile_latest_or_final_root",
  "orm_prod_query_logging",
  "console_log_sensitive_field",
]);

const CRITICAL_HIGH_PREFIXES = new Set([
  "SEC-01",
  "SEC-02",
  "SEC-06",
  "MOB-01",
  "MOB-05",
  "DSK-01",
  "DSK-02",
  "DSK-05",
  "CLD-01",
  "CLD-02",
  "CLD-05",
  "CLD-07",
  "CLD-08",
  "CLD-13",
  "CLD-15",
  "DAT-01",
  "DAT-03",
  "DAT-05",
  "DAT-06",
  "DAT-09",
]);

export function sanitizeSarifText(text) {
  return String(text ?? "")
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u2028\u2029\p{Default_Ignorable_Code_Point}]/gu, "");
}

function safeEncodeUriSegment(seg) {
  const wellFormed = typeof seg.toWellFormed === "function" ? seg.toWellFormed() : seg;
  try {
    return encodeURIComponent(wellFormed);
  } catch {
    return encodeURIComponent(wellFormed.replace(/[\uD800-\uDFFF]/g, "\uFFFD"));
  }
}

export function normalizeSarifUri(filePath) {
  const cleaned = sanitizeSarifText(filePath)
    .replace(/\\/g, "/")
    .replace(/^(?:\.\/)+/, "")
    .replace(/^\/+/, "");
  if (!cleaned) return "unknown";
  const segments = cleaned
    .split("/")
    .filter((seg) => seg.length > 0 && seg !== "." && seg !== "..")
    .map((seg) => safeEncodeUriSegment(seg));
  return segments.length > 0 ? segments.join("/") : "unknown";
}

function toFriendlyRuleName(detectorId) {
  return String(detectorId || "SeviaLead")
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((part) => part[0].toUpperCase() + part.slice(1))
    .join("");
}

function getRuleScoring(rule, detectorId) {
  if (HARDENING_DETECTOR_IDS.has(detectorId)) {
    return { level: "note", precision: "medium", securitySeverity: "4.5" };
  }
  const precision = MEDIUM_PRECISION_DETECTOR_IDS.has(detectorId) ? "medium" : "high";
  const securitySeverity = CRITICAL_HIGH_PREFIXES.has(rule) ? "8.5" : "7.2";
  return { level: "warning", precision, securitySeverity };
}

function isPathWithinRoot(rootPath, candidatePath) {
  const rootPrefix = rootPath.endsWith(path.sep) ? rootPath : rootPath + path.sep;
  if (process.platform === "win32" || process.platform === "darwin") {
    return candidatePath.toLowerCase().startsWith(rootPrefix.toLowerCase());
  }
  return candidatePath.startsWith(rootPrefix);
}

function readSafeLineForHash(realRoot, relFile, lineNumber, fileLineCache) {
  if (!realRoot || !relFile || !Number.isInteger(lineNumber) || lineNumber < 1) return null;
  const relPosix = String(relFile).replace(/\\/g, "/").replace(/^(?:\.\/)+/, "");
  if (!relPosix || relPosix.startsWith("/") || relPosix.split("/").includes("..")) return null;
  let lines = fileLineCache.get(relPosix);
  if (lines === undefined) {
    lines = null;
    try {
      const candidate = path.resolve(realRoot, relPosix);
      if (isPathWithinRoot(realRoot, candidate)) {
        const realCandidate = fs.realpathSync(candidate);
        if (isPathWithinRoot(realRoot, realCandidate)) {
          const st = fs.statSync(realCandidate);
          if (st.isFile() && st.size <= MAX_FINGERPRINT_FILE_BYTES) {
            lines = fs.readFileSync(realCandidate, "utf8").replace(/^\uFEFF/, "").split(/\r?\n/);
          }
        }
      }
    } catch {
      lines = null;
    }
    fileLineCache.set(relPosix, lines);
  }
  if (!Array.isArray(lines) || lineNumber > lines.length) return null;
  const rawLine = lines[lineNumber - 1];
  if (typeof rawLine !== "string" || rawLine.length > MAX_LINE_BYTES) return null;
  const trimmed = rawLine.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function computePrimaryLocationLineHash(ruleId, uri, startLine, lineText) {
  const basis = lineText !== null ? `${ruleId}|${uri}|${lineText}` : `${ruleId}|${uri}|line:${startLine}`;
  return crypto.createHash("sha256").update(basis, "utf8").digest("hex").slice(0, 32);
}

/**
 * Normalize single-platform or multi-platform CLI inventory payload into
 * a uniform structure for SARIF generation.
 */
function normalizeExcludedPlatformSignals(rawSignals) {
  if (!Array.isArray(rawSignals)) return [];
  return rawSignals
    .filter((entry) => entry && typeof entry.platform === "string")
    .map((entry) => ({
      platform: sanitizeSarifText(entry.platform),
      directories: Array.isArray(entry.directories)
        ? entry.directories.map((d) => sanitizeSarifText(d)).filter(Boolean)
        : [],
    }));
}

function normalizeInventoryInput(inventoryPayload, fallbackPlatform = "web") {
  if (inventoryPayload && inventoryPayload.results && Array.isArray(inventoryPayload.platforms)) {
    return {
      target: inventoryPayload.target || ".",
      platforms: inventoryPayload.platforms.map((p) => sanitizeSarifText(p)),
      totalFilesWalked: Number(inventoryPayload.total_files_walked || 0),
      totalFilesScanned: Number(inventoryPayload.total_files_scanned || 0),
      filesScannedByPlatform: inventoryPayload.files_scanned_by_platform || {},
      rawTotalRedFlags: Number(inventoryPayload.raw_total_red_flags ?? inventoryPayload.total_red_flags ?? 0),
      supersededRedFlags: Number(inventoryPayload.superseded_red_flags || 0),
      excludedPlatformSignals: normalizeExcludedPlatformSignals(inventoryPayload.excluded_platform_signals),
      autoFallbackFromExcludedPaths: Boolean(inventoryPayload.auto_fallback_from_excluded_paths),
      resultsByPlatform: inventoryPayload.results,
    };
  }

  const platform = sanitizeSarifText(inventoryPayload?.platform || fallbackPlatform || "web") || "web";
  const walked = Number(inventoryPayload?.total_files_walked ?? inventoryPayload?.coverage?.files_walked ?? 0);
  const scanned = Number(
    inventoryPayload?.total_files_scanned ?? inventoryPayload?.coverage?.files_pattern_scanned ?? 0
  );
  return {
    target: inventoryPayload?.target || ".",
    platforms: [platform],
    totalFilesWalked: walked,
    totalFilesScanned: scanned,
    filesScannedByPlatform: { [platform]: scanned },
    rawTotalRedFlags: Number(inventoryPayload?.total_red_flags || 0),
    supersededRedFlags: 0,
    excludedPlatformSignals: normalizeExcludedPlatformSignals(
      inventoryPayload?.excluded_platform_signals ?? inventoryPayload?.coverage?.excluded_platform_signals
    ),
    autoFallbackFromExcludedPaths: Boolean(
      inventoryPayload?.auto_fallback_from_excluded_paths ??
        inventoryPayload?.coverage?.auto_fallback_from_excluded_paths
    ),
    resultsByPlatform: { [platform]: inventoryPayload || {} },
  };
}

/**
 * Convert a sevia single-platform or multi-platform inventory JSON object into
 * an OASIS SARIF 2.1.0 log object compatible with GitHub Code Scanning.
 */
export function buildSarifLog(
  inventoryPayload,
  { toolVersion = "0.0.0", targetDir = null, fallbackPlatform = "web", maxResults = GITHUB_MAX_RESULTS_PER_RUN } = {}
) {
  const norm = normalizeInventoryInput(inventoryPayload, fallbackPlatform);
  let realRoot = null;
  if (targetDir || norm.target) {
    try {
      realRoot = fs.realpathSync(path.resolve(targetDir || norm.target));
    } catch {
      realRoot = null;
    }
  }

  const fileLineCache = new Map();
  const ruleMap = new Map();
  const rawFindings = [];
  const coverageByPlatform = {};
  const recommendedSet = new Set();
  let allCoverageComplete = true;
  let anyChildRedFlagsTruncated = false;

  for (const plat of norm.platforms) {
    const platRes = norm.resultsByPlatform[plat] || {};
    if (
      platRes.red_flags_truncated === true ||
      (platRes.red_flags_truncated === undefined && platRes.truncated === true)
    ) {
      anyChildRedFlagsTruncated = true;
    }
    const cov = platRes.coverage || null;
    if (cov) {
      if (!cov.complete) allCoverageComplete = false;
      coverageByPlatform[plat] = {
        complete: Boolean(cov.complete),
        files_walked: Number(cov.files_walked || 0),
        files_pattern_scanned: Number(cov.files_pattern_scanned || 0),
        files_truncated: Boolean(cov.files_truncated),
        skipped_overlong_lines: Number(cov.skipped_overlong_lines || 0),
        skipped_dirs_total: Number(cov.skipped_dirs_total || 0),
        skipped_files_total: Number(cov.skipped_files_total || 0),
        unscanned_languages: Array.isArray(cov.unscanned_languages)
          ? cov.unscanned_languages.map((l) => `${sanitizeSarifText(l.language)}(${Number(l.files || 0)})`)
          : [],
        ...(Array.isArray(cov.excluded_stack_signals) && cov.excluded_stack_signals.length > 0
          ? {
              excluded_stack_signals: cov.excluded_stack_signals.map((s) => {
                const dirs = Array.isArray(s.directories) ? s.directories.map((d) => sanitizeSarifText(d)).join(", ") : "";
                return `${sanitizeSarifText(s.stack)}(${dirs})`;
              }),
            }
          : {}),
      };
    } else {
      allCoverageComplete = false;
    }

    if (Array.isArray(platRes.recommended_resources)) {
      const skillName = SKILL_NAME_BY_PLATFORM[plat] || `sevia-${sanitizeSarifText(plat)}-security`;
      for (const relRes of platRes.recommended_resources) {
        recommendedSet.add(`${skillName}/${sanitizeSarifText(relRes)}`);
      }
    }

    const flags = Array.isArray(platRes.red_flags) ? platRes.red_flags : [];
    for (const rf of flags) {
      if (!rf || rf.superseded_by) continue;
      const ruleCode = sanitizeSarifText(rf.rule || "SEC-00");
      const detectorId = sanitizeSarifText(rf.id || "unknown_detector");
      const ruleId = `${ruleCode}/${detectorId}`;
      const message = sanitizeSarifText(rf.message || `Heuristic lead for ${ruleCode}`);
      const scoring = getRuleScoring(ruleCode, detectorId);

      if (!ruleMap.has(ruleId)) {
        const skillName = SKILL_NAME_BY_PLATFORM[plat] || `sevia-${plat}-security`;
        ruleMap.set(ruleId, {
          id: ruleId,
          name: toFriendlyRuleName(detectorId),
          shortDescription: { text: message },
          fullDescription: {
            text: `${message}. Heuristic Pass 1 lead mapped to ${ruleCode} (${skillName}); verify surrounding context and falsify in Pass 2 before reporting as EXPLOITABLE.`,
          },
          helpUri: "https://github.com/adnan-rabban/sevia#readme",
          help: {
            text: `${message}\n\nRule: ${ruleCode} (${skillName})\nDetector: ${detectorId}\nNote: Pass 1 heuristic lead (requires_falsification=true). Review surrounding code and apply ${skillName}/SKILL.md before treating as EXPLOITABLE.`,
            markdown: `**${message}**\n\n- **Rule:** \`${ruleCode}\` (\`${skillName}\`)\n- **Detector:** \`${detectorId}\`\n- **Triage:** Pass 1 heuristic lead (\`requires_falsification: true\`). Verify surrounding context and apply \`${skillName}/SKILL.md\` before reporting as \`EXPLOITABLE\`.`,
          },
          defaultConfiguration: {
            level: scoring.level,
          },
          properties: {
            tags: ["security", "sevia", plat, ruleCode],
            precision: scoring.precision,
            "security-severity": scoring.securitySeverity,
            seviaRule: ruleCode,
            seviaDetectorId: detectorId,
            seviaPlatform: plat,
          },
        });
      }

      const uri = normalizeSarifUri(rf.file || "unknown");
      const startLine = Math.max(1, Math.trunc(Number(rf.line) || 1));
      const lineText = readSafeLineForHash(realRoot, rf.file, startLine, fileLineCache);
      const baseHash = computePrimaryLocationLineHash(ruleId, uri, startLine, lineText);

      rawFindings.push({
        sortSeverity: Number(scoring.securitySeverity),
        sortUri: uri,
        sortLine: startLine,
        sortRuleId: ruleId,
        baseHash,
        result: {
          ruleId,
          level: scoring.level,
          message: {
            text: `${message} [${ruleCode}; Pass 1 lead - verify & falsify in Pass 2]`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri,
                  uriBaseId: "%SRCROOT%",
                },
                region: {
                  startLine,
                },
              },
            },
          ],
          partialFingerprints: {
            primaryLocationLineHash: baseHash,
          },
          properties: {
            requires_falsification: rf.requires_falsification !== false,
            signal: sanitizeSarifText(rf.signal || "HIGH_RISK_PATTERN"),
            sevia_rule: ruleCode,
            sevia_detector_id: detectorId,
            sevia_platform: plat,
          },
        },
      });
    }
  }

  // Deterministic rule ordering and exact ruleIndex assignment
  const rules = [...ruleMap.values()].sort((a, b) => a.id.localeCompare(b.id));
  const ruleIndexById = new Map(rules.map((r, idx) => [r.id, idx]));

  // Assign deterministic per-file occurrence suffixes (:1, :2, ...) in ascending line order
  // so duplicate identical vulnerable lines inside the same file do not collide in Code Scanning.
  rawFindings.sort(
    (a, b) =>
      a.sortUri.localeCompare(b.sortUri) ||
      a.sortRuleId.localeCompare(b.sortRuleId) ||
      a.sortLine - b.sortLine
  );
  const hashOccurrences = new Map();
  for (const item of rawFindings) {
    const occKey = `${item.sortRuleId}|${item.sortUri}|${item.baseHash}`;
    const occ = (hashOccurrences.get(occKey) || 0) + 1;
    hashOccurrences.set(occKey, occ);
    item.result.partialFingerprints.primaryLocationLineHash = `${item.baseHash}:${occ}`;
  }

  // Prioritize highest security-severity first before enforcing the result cap
  rawFindings.sort(
    (a, b) =>
      b.sortSeverity - a.sortSeverity ||
      a.sortUri.localeCompare(b.sortUri) ||
      a.sortLine - b.sortLine ||
      a.sortRuleId.localeCompare(b.sortRuleId)
  );

  const cap = Number.isInteger(maxResults) && maxResults > 0 ? maxResults : GITHUB_MAX_RESULTS_PER_RUN;
  const sarifResultsTruncated = rawFindings.length > cap || anyChildRedFlagsTruncated;
  const selected = rawFindings.length > cap ? rawFindings.slice(0, cap) : rawFindings;

  // Assign deterministic ruleIndex matching tool.driver.rules
  const results = selected.map((item) => ({
    ...item.result,
    ruleIndex: ruleIndexById.get(item.result.ruleId),
  }));

  const automationId = `sevia/${norm.platforms.join("+")}/`;

  return {
    $schema: SARIF_SCHEMA_URI,
    version: SARIF_VERSION,
    runs: [
      {
        automationDetails: {
          id: automationId,
        },
        tool: {
          driver: {
            name: "sevia",
            fullName: "sevia offline security guard",
            version: sanitizeSarifText(toolVersion),
            informationUri: "https://github.com/adnan-rabban/sevia",
            rules,
          },
        },
        columnKind: "utf16CodeUnits",
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              platforms: norm.platforms,
              total_files_walked: norm.totalFilesWalked,
              total_files_scanned: norm.totalFilesScanned,
              files_scanned_by_platform: norm.filesScannedByPlatform,
              total_active_results: rawFindings.length,
              returned_results: results.length,
              raw_total_red_flags: norm.rawTotalRedFlags,
              superseded_red_flags: norm.supersededRedFlags,
              sarif_results_truncated: sarifResultsTruncated,
              coverage_complete: allCoverageComplete,
              coverage_by_platform: coverageByPlatform,
              ...(norm.excludedPlatformSignals.length > 0
                ? {
                    excluded_platform_signals: norm.excludedPlatformSignals,
                    ...(norm.autoFallbackFromExcludedPaths ? { auto_fallback_from_excluded_paths: true } : {}),
                  }
                : {}),
              recommended_resources: [...recommendedSet].sort(),
            },
          },
        ],
        results,
      },
    ],
  };
}
