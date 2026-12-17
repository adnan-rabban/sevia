#!/usr/bin/env python3
"""Validates all sevia skills (web, mobile, desktop), sequential rule IDs, resources, baselines.json, and plugin manifests."""
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ERRORS = []


def err(msg: str) -> None:
    ERRORS.append(msg)


def read_text(rel: str) -> str:
    full = os.path.join(ROOT, rel)
    if not os.path.exists(full):
        err(f"Missing required file: {rel}")
        return ""
    with open(full, "r", encoding="utf-8") as f:
        return f.read()


def check_frontmatter(rel: str, expected_name: str) -> str:
    text = read_text(rel)
    if not text:
        return ""
    m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n", text, re.S)
    if not m:
        err(f"{rel}: missing YAML frontmatter")
        return text
    fm = m.group(1)

    parsed = None
    try:
        import yaml  # type: ignore
    except ImportError:
        yaml = None

    if yaml is not None:
        try:
            parsed = yaml.safe_load(fm)
        except Exception as exc:
            err(f"{rel}: invalid YAML frontmatter ({exc})")
            return text
        if not isinstance(parsed, dict):
            err(f"{rel}: YAML frontmatter must be a mapping")
            return text
        name_val = parsed.get("name")
        desc_val = parsed.get("description")
    else:
        for idx, line in enumerate(fm.splitlines(), start=2):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if ":" not in line:
                continue
            _, raw_val = line.split(":", 1)
            val = raw_val.strip()
            is_quoted = (
                (val.startswith('"') and val.endswith('"') and len(val) >= 2)
                or (val.startswith("'") and val.endswith("'") and len(val) >= 2)
            )
            if val and not is_quoted and val not in (">", ">-", "|", "|-") and ": " in val:
                err(f"{rel}: line {idx} has unquoted ': ' in YAML scalar (quote the value)")
        name_m = re.search(r"^name:\s*(\S+)\s*$", fm, re.M)
        desc_m = re.search(r"^description:\s*(.+)$", fm, re.M)
        name_val = name_m.group(1).strip("'\"") if name_m else None
        desc_val = desc_m.group(1).strip().strip("'\"") if desc_m else None

    if name_val != expected_name:
        err(f"{rel}: frontmatter name mismatch (expected '{expected_name}')")
    if not isinstance(desc_val, str) or len(desc_val.strip()) < 30:
        err(f"{rel}: frontmatter description missing or too short")
    return text


def check_sequential_rules(rel: str, text: str, prefix: str, count: int) -> None:
    found = re.findall(rf"-\s+\*\*{prefix}-(\d{{2}})\s*\(", text)
    expected = [f"{i:02d}" for i in range(1, count + 1)]
    if found != expected:
        err(
            f"{rel}: rule IDs out of order or incomplete for {prefix}-01..{prefix}-{count:02d} "
            f"(got {len(found)} items: {found[:5]}...{found[-5:]})"
        )


def check_version_sync() -> None:
    pkg = json.loads(read_text("package.json") or "{}")
    ver = pkg.get("version")
    if not ver:
        err("package.json: missing version")
        return

    manifests = [
        ".antigravity-plugin/plugin.json",
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        ".cursor-plugin/plugin.json",
        ".codex-plugin/plugin.json",
        ".cline-plugin/plugin.json",
        ".kimi-plugin/plugin.json",
        ".qoder-plugin/plugin.json",
        ".agents/plugins/marketplace.json",
        ".omp-plugin/marketplace.json",
        "gemini-extension.json",
        "plugin.json",
    ]
    for rel in manifests:
        raw = read_text(rel)
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            err(f"{rel}: invalid JSON ({exc})")
            continue
        if "version" in data and data["version"] != ver:
            err(f"{rel}: version {data['version']} != package.json {ver}")
        if "metadata" in data and isinstance(data["metadata"], dict):
            if data["metadata"].get("version") != ver:
                err(f"{rel}: metadata.version != {ver}")
        for plug in data.get("plugins", []):
            if "version" in plug and plug["version"] != ver:
                err(f"{rel}: plugin entry version {plug['version']} != {ver}")

    cl = read_text("CHANGELOG.md")
    if cl:
        m = re.search(r"^##\s+\[(\d+\.\d+\.\d+)\]", cl, re.M)
        if not m or m.group(1) != ver:
            err(f"CHANGELOG.md: latest version {m.group(1) if m else 'none'} != package.json {ver}")
        for label, count in (("web-security", 44), ("mobile-security", 16), ("desktop-security", 16)):
            if not re.search(rf"`{label}`:\s*{count}\s+rules", cl):
                err(f"CHANGELOG.md: expected '`{label}`: {count} rules'")

    targets = read_text("cli/targets.mjs")
    if targets:
        for label, count in (("web-security", 44), ("mobile-security", 16), ("desktop-security", 16)):
            if not re.search(rf'"{label}":\s*"{count}-rule', targets):
                err(f'cli/targets.mjs: expected "{label}": "{count}-rule..."')


def check_resources_and_baselines() -> None:
    expected_web_resources = [
        "01-identity-access-session.md",
        "02-input-api-upload-ws.md",
        "03-logic-concurrency-dos-infra.md",
        "04-ai-llm-mcp-agentic.md",
        "05-supply-chain-cve-tdd-owasp2025.md",
        "06-frontend-client-web.md",
        "stacks/baas-nextjs-payments.md",
        "stacks/rust.md",
        "stacks/java.md",
        "stacks/python.md",
        "stacks/go.md",
        "stacks/php.md",
    ]
    stale_refs = (
        "06-vibecoder",
        "06-baas-nextjs-payments.md",
        "07-frontend-client-web.md",
        "08-rust-backend.md",
    )
    for fname in expected_web_resources:
        rel = f"skills/web-security/resources/{fname}"
        txt = read_text(rel)
        for stale in stale_refs:
            if stale in txt:
                err(f"{rel}: stale reference to {stale}")

    web_skill_txt = read_text("skills/web-security/SKILL.md")
    for stale in stale_refs:
        if stale in web_skill_txt:
            err(f"skills/web-security/SKILL.md: stale reference to {stale}")

    expected_mobile_resources = [
        "01-android-platform.md",
        "02-ios-platform.md",
        "stacks/react-native-expo.md",
        "stacks/flutter.md",
        "stacks/native-ffi-rust-cpp.md",
    ]
    for fname in expected_mobile_resources:
        rel = f"skills/mobile-security/resources/{fname}"
        txt = read_text(rel)
        if "01-android-ios-deep-dive.md" in txt:
            err(f"{rel}: stale reference to 01-android-ios-deep-dive.md")

    mob_skill_txt = read_text("skills/mobile-security/SKILL.md")
    if "01-android-ios-deep-dive.md" in mob_skill_txt:
        err("skills/mobile-security/SKILL.md: stale reference to 01-android-ios-deep-dive.md")

    expected_desktop_resources = [
        "01-windows-platform.md",
        "02-macos-platform.md",
        "03-linux-platform.md",
        "stacks/electron.md",
        "stacks/tauri.md",
        "stacks/rust-native.md",
    ]
    for fname in expected_desktop_resources:
        rel = f"skills/desktop-security/resources/{fname}"
        txt = read_text(rel)
        if "01-electron-tauri-native-deep-dive.md" in txt:
            err(f"{rel}: stale reference to 01-electron-tauri-native-deep-dive.md")

    dsk_skill_txt = read_text("skills/desktop-security/SKILL.md")
    if "01-electron-tauri-native-deep-dive.md" in dsk_skill_txt:
        err("skills/desktop-security/SKILL.md: stale reference to 01-electron-tauri-native-deep-dive.md")

    b_raw = read_text("skills/web-security/baselines.json")
    if b_raw:
        try:
            b = json.loads(b_raw)
            for key in ("schema_version", "last_updated", "freshness_policy", "ecosystems"):
                if key not in b:
                    err(f"baselines.json: missing top-level key '{key}'")
            fp = b.get("freshness_policy")
            if isinstance(fp, dict):
                if not isinstance(fp.get("stale_after_days"), int) or fp.get("stale_after_days", 0) <= 0:
                    err("baselines.json: freshness_policy.stale_after_days must be a positive integer")
                if not isinstance(fp.get("precedence"), list) or not fp.get("precedence"):
                    err("baselines.json: freshness_policy.precedence must be a non-empty list")
                if not isinstance(fp.get("floor_semantics"), str) or not fp.get("floor_semantics").strip():
                    err("baselines.json: freshness_policy.floor_semantics must be a non-empty string")
            elif "freshness_policy" in b:
                err("baselines.json: freshness_policy must be an object")
            node_rt = b.get("ecosystems", {}).get("node", {}).get("runtime_baselines", {})
            for line in ("22_lts", "24_lts", "26_active_lts"):
                if line not in node_rt:
                    err(f"baselines.json: missing node runtime_baselines.{line}")
        except json.JSONDecodeError as exc:
            err(f"baselines.json: invalid JSON ({exc})")

    read_text("skills/web-security/scripts/audit-guard.cjs")
    read_text("skills/mobile-security/scripts/mobile-guard.cjs")
    read_text("skills/desktop-security/scripts/desktop-guard.cjs")
    if "web_security_skill_dir" in mob_skill_txt or "audit-guard.cjs" in mob_skill_txt:
        err("skills/mobile-security/SKILL.md: cross-skill dependency on web-security audit-guard.cjs (use mobile-guard.cjs)")
    if "web_security_skill_dir" in dsk_skill_txt or "audit-guard.cjs" in dsk_skill_txt:
        err("skills/desktop-security/SKILL.md: cross-skill dependency on web-security audit-guard.cjs (use desktop-guard.cjs)")


def check_no_hardcoded_versions() -> None:
    b_raw = read_text("skills/web-security/baselines.json")
    if not b_raw:
        return
    try:
        b = json.loads(b_raw)
    except json.JSONDecodeError:
        return

    versions: set[str] = set()

    def walk(obj) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k not in ("advisory_notes", "advisories", "manual_review_metadata"):
                    walk(v)
        elif isinstance(obj, list):
            for item in obj:
                walk(item)
        elif isinstance(obj, str) and re.fullmatch(r"\d+\.\d+\.\d+", obj):
            versions.add(obj)

    walk(b.get("ecosystems", {}))
    targets = sorted(
        glob.glob(os.path.join(ROOT, "skills", "**", "*.md"), recursive=True)
        + glob.glob(os.path.join(ROOT, "skills", "**", "*.cjs"), recursive=True)
    )
    for path in targets:
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()
        rel = os.path.relpath(path, ROOT).replace("\\", "/")
        for v in sorted(versions):
            if re.search(rf"(?<!\d){re.escape(v)}(?!\d)", text):
                err(f"{rel}: hardcoded baseline version {v} (reference baselines.json instead)")


def check_resource_structure() -> None:
    skill_groups = {
        "web-security": (6, 6, 3),
        "mobile-security": (6, 6, 2),
        "desktop-security": (6, 6, 3),
    }
    for skill, (min_patterns, min_checks, min_snippets) in skill_groups.items():
        other_skills = [s for s in skill_groups if s != skill]
        res_dir = os.path.join(ROOT, "skills", skill, "resources")
        for path in sorted(glob.glob(os.path.join(res_dir, "**", "*.md"), recursive=True)):
            rel = os.path.relpath(path, ROOT).replace("\\", "/")
            txt = read_text(rel)
            if not txt:
                continue
            tell_n = len(re.findall(r"\*\*Tell:\*\*", txt))
            why_n = len(re.findall(r"\*\*Why:\*\*", txt))
            fix_n = len(re.findall(r"\*\*Fix:\*\*", txt))
            if tell_n < min_patterns or why_n < min_patterns or fix_n < min_patterns:
                err(
                    f"{rel}: structural depth below floor (Tell={tell_n}, Why={why_n}, Fix={fix_n}; min {min_patterns})"
                )
            if not re.search(r"^## .*Checklist\b", txt, re.M):
                err(f"{rel}: missing '## ... Checklist' section")
            chk_n = len(re.findall(r"^- \[ \] ", txt, re.M))
            if chk_n < min_checks:
                err(f"{rel}: checklist has only {chk_n} items (min {min_checks})")
            snip_n = len(re.findall(r"^\s*```", txt, re.M)) // 2
            if snip_n < min_snippets:
                err(f"{rel}: code snippets below floor ({snip_n}; min {min_snippets})")
            for other in other_skills:
                if f"../{other}" in txt or f"skills/{other}" in txt:
                    err(f"{rel}: forbidden cross-skill file dependency on {other}")


def check_budgets_and_stoplines() -> None:
    size_caps = {
        "skills/web-security/SKILL.md": 20 * 1024,
        "skills/mobile-security/SKILL.md": 12 * 1024,
        "skills/desktop-security/SKILL.md": 12 * 1024,
    }
    for rel, max_bytes in size_caps.items():
        full = os.path.join(ROOT, rel)
        if not os.path.exists(full):
            continue
        actual = os.path.getsize(full)
        if actual > max_bytes:
            err(f"{rel}: size {actual / 1024:.2f} KB exceeds {max_bytes // 1024} KB budget cap")

    guard_scripts = [
        "skills/web-security/scripts/audit-guard.cjs",
        "skills/mobile-security/scripts/mobile-guard.cjs",
        "skills/desktop-security/scripts/desktop-guard.cjs",
    ]
    for guard_rel in guard_scripts:
        guard_txt = read_text(guard_rel)
        if not guard_txt:
            continue
        m = re.search(r"const\s+RED_FLAG_RULES\s*=\s*\[(.*?)\n\];", guard_txt, re.S)
        if not m:
            err(f"{guard_rel}: could not locate RED_FLAG_RULES")
        else:
            rule_count = len(re.findall(r"^\s*id:\s*'[^']+',", m.group(1), re.M))
            if rule_count == 0 or rule_count > 40:
                err(f"{guard_rel}: RED_FLAG_RULES count {rule_count} outside stop-line bounds (1..40)")


def check_standards_coverage() -> None:
    res05 = "skills/web-security/resources/05-supply-chain-cve-tdd-owasp2025.md"
    txt05 = read_text(res05)
    if txt05:
        cwe_top25 = [
            79, 89, 352, 862, 787, 22, 416, 125, 78, 94, 120, 434, 476,
            121, 502, 122, 863, 20, 284, 200, 306, 918, 77, 639, 770,
        ]
        missing_cwe = [f"CWE-{cid}" for cid in cwe_top25 if not re.search(rf"\bCWE-{cid}\b", txt05)]
        if missing_cwe:
            err(f"{res05}: missing 2025 CWE Top 25 entries: {', '.join(missing_cwe)}")

        missing_api = [f"API{n}:2023" for n in range(1, 11) if not re.search(rf"\bAPI{n}:2023\b", txt05)]
        if missing_api:
            err(f"{res05}: missing OWASP API Top 10:2023 entries: {', '.join(missing_api)}")

        required_markers = [
            "SLSA v1.2",
            "Source Track",
            "CycloneDX",
            "SPDX",
            "OpenVEX",
            "gh attestation verify",
            "cosign verify-attestation",
            "SP 800-218",
            "SP 800-218A",
            "PS.1",
            "PW.4",
            "RV.1",
            "`L1`",
            "`L2`",
            "`L3`",
            "EXPOSURE",
            "PRIVILEGE",
        ]
        missing_markers = [m for m in required_markers if m not in txt05]
        if missing_markers:
            err(f"{res05}: missing required standards markers: {', '.join(missing_markers)}")

    surface_checks = {
        "skills/web-security/resources/01-identity-access-session.md": ["KMS", "key_id", "AAD", "V11"],
        "skills/web-security/resources/02-input-api-upload-ws.md": ["API9:2023", "API10:2023", "415 Unsupported Media Type"],
        "skills/web-security/resources/03-logic-concurrency-dos-infra.md": ["CWE-117", "V16"],
        "skills/web-security/resources/04-ai-llm-mcp-agentic.md": ["SP 800-218A"],
    }
    for rel, markers in surface_checks.items():
        txt = read_text(rel)
        if not txt:
            continue
        missing = [m for m in markers if m not in txt]
        if missing:
            err(f"{rel}: missing required standards markers: {', '.join(missing)}")


def check_mobile_standards_coverage() -> None:
    mob_skill = read_text("skills/mobile-security/SKILL.md")
    if mob_skill:
        missing_skill = [
            m
            for m in ("MASVS v2.1", "MASWE v1.0", "Mobile Top 10:2024", "Evidence Rule")
            if m not in mob_skill
        ]
        if missing_skill:
            err(f"skills/mobile-security/SKILL.md: missing required mobile standards markers: {', '.join(missing_skill)}")

    os_crosswalk_files = [
        "skills/mobile-security/resources/01-android-platform.md",
        "skills/mobile-security/resources/02-ios-platform.md",
    ]
    for rel in os_crosswalk_files:
        txt = read_text(rel)
        if not txt:
            continue
        missing_m = [f"M{n}:" for n in range(1, 11) if not re.search(rf"\bM{n}:", txt)]
        if missing_m:
            err(f"{rel}: missing OWASP Mobile Top 10:2024 entries: {', '.join(missing_m)}")
        for prefix in ("MASWE-", "CWE-"):
            if prefix not in txt:
                err(f"{rel}: missing {prefix}* standards citations")

    mobile_surface_checks = {
        "skills/mobile-security/resources/01-android-platform.md": [
            "removeLaunchSecurityProtection",
            "USE_LOOPBACK_INTERFACE",
            "ACCESS_LOCAL_NETWORK",
            "AdvancedProtectionManager",
            "System.load()",
            "Certificate Transparency",
            "AuthTabIntent",
            "dynamic_app_link_components",
            "CVE-2026-38093",
            "CredentialManager",
            "appAccessRiskVerdict",
            "Device Recall",
        ],
        "skills/mobile-security/resources/02-ios-platform.md": [
            "checked-allocations",
            "CryptoKit",
            "XWingMLKEM768X25519",
            "IntentAuthenticationPolicy",
            "requiresLocalDeviceAuthentication",
            "ASAuthorizationPlatformPublicKeyCredentialProvider",
            "webcredentials:",
        ],
        "skills/mobile-security/resources/stacks/react-native-expo.md": [
            "CVE-2025-11953",
            "CVE-2025-55182",
            "CVE-2026-130629",
            "CVE-2026-138378",
            "new URL(",
        ],
        "skills/mobile-security/resources/stacks/flutter.md": [
            "CVE-2026-27704",
            "CVE-2026-38093",
            "Uri.tryParse(",
        ],
        "skills/mobile-security/resources/stacks/native-ffi-rust-cpp.md": [
            "CVE-2026-42184",
            "GHSA-w28w-mhc8-qvjv",
            "CVE-2026-95623",
            "scopeRedirects",
            "CVE-2026-95627",
            "GHSA-9g54-6x48-9vpw",
            "max-page-size=16384",
            "MIE",
        ],
    }
    for rel, markers in mobile_surface_checks.items():
        txt = read_text(rel)
        if not txt:
            continue
        missing = [m for m in markers if m not in txt]
        if missing:
            err(f"{rel}: missing required mobile standards/CVE markers: {', '.join(missing)}")

    # Regression guard: MOB-15 must not recommend launchMode="singleTask" as a task hijacking mitigation
    if mob_skill:
        mob15 = next((l for l in mob_skill.splitlines() if l.startswith("- **MOB-15")), "")
        if "singleTask" in mob15:
            err('skills/mobile-security/SKILL.md: MOB-15 must not recommend launchMode="singleTask" (it is a task hijacking precondition, not a mitigation)')

    # Regression guard: WebView origin checks must use URL/Uri parsing, never prefix .startsWith('https://...')
    for rel in (
        "skills/mobile-security/resources/stacks/react-native-expo.md",
        "skills/mobile-security/resources/stacks/flutter.md",
    ):
        txt = read_text(rel)
        if txt and re.search(r"\.startsWith\(\s*['\"]https://", txt):
            err(f"{rel}: unsafe WebView origin prefix check (.startsWith('https://...')) found; use URL/Uri parsing")


def check_desktop_standards_coverage() -> None:
    dsk_skill = read_text("skills/desktop-security/SKILL.md")
    if dsk_skill:
        missing_skill = [
            m
            for m in ("OWASP Desktop App Security Top 10", "DA1", "DA10", "CWE Top 25", "SP 800-218", "SLSA", "Evidence Rule")
            if m not in dsk_skill
        ]
        if missing_skill:
            err(f"skills/desktop-security/SKILL.md: missing required desktop standards markers: {', '.join(missing_skill)}")

    os_crosswalk_files = [
        "skills/desktop-security/resources/01-windows-platform.md",
        "skills/desktop-security/resources/02-macos-platform.md",
        "skills/desktop-security/resources/03-linux-platform.md",
    ]
    for rel in os_crosswalk_files:
        txt = read_text(rel)
        if not txt:
            continue
        missing_da = [f"DA{n}" for n in range(1, 11) if not re.search(rf"\bDA{n}\b", txt)]
        if missing_da:
            err(f"{rel}: missing OWASP Desktop App Security Top 10 entries: {', '.join(missing_da)}")
        for prefix in ("CWE-", "NIST SSDF"):
            if prefix not in txt:
                err(f"{rel}: missing {prefix} standards citations")

    desktop_surface_checks = {
        "skills/desktop-security/resources/01-windows-platform.md": [
            "Administrator Protection",
            "Azure Artifact Signing",
            "App Control for Business",
            "App-Bound Encryption",
            "ExcludeClipboardContentFromMonitorProcessing",
            "WDA_EXCLUDEFROMCAPTURE",
            "AddHostObjectToScript",
            "SetVirtualHostNameToFolderMapping",
            "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
            "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
            "DangerousAcceptAnyServerCertificateValidator",
            "FILE_FLAG_OPEN_REPARSE_POINT",
            "GetFinalPathNameByHandleW",
            "CVE-2024-24576",
            "GHSA-c8qg-xhgr-798r",
        ],
        "skills/desktop-security/resources/02-macos-platform.md": [
            "MIE",
            "EMTE",
            "checked-allocations",
            "NSLocalNetworkUsageDescription",
            "NSAllowsArbitraryLoads",
            "CVE-2025-10015",
            "GHSA-rw5q-p75w-q253",
            "GHSA-gcjm-h3jh-p2vc",
            "CVE-2026-137938",
            "CVE-2026-137939",
            "org.nspasteboard.ConcealedType",
            "NSWindow.sharingType",
            "osascript",
            "SMAppService",
            "setCodeSigningRequirement",
            "kSecUseDataProtectionKeychain",
        ],
        "skills/desktop-security/resources/03-linux-platform.md": [
            "org.freedesktop.portal.Secret",
            "CVE-2026-34078",
            "CVE-2026-90616",
            "CVE-2026-97023",
            "CVE-2026-97024",
            "CVE-2026-133842",
            "CVE-2026-133845",
            "CVE-2026-5674",
            "CVE-2026-54672",
            "GHSA-r5j2-ghh9-2jqw",
            "CVE-2026-34157",
            "Landlock",
            "GTK_MODULES",
            "Full RELRO",
            "Exec=/usr/bin/myapp -- %u",
        ],
        "skills/desktop-security/resources/stacks/electron.md": [
            "GHSA-5q23-9fhh-mfv4",
            "GHSA-9qg3-w338-qgj3",
            "GHSA-9vrx-2w5f-5mw4",
            "CVE-2026-34769",
            "CVE-2026-34773",
            "CVE-2026-54673",
            "remote-debugging-port",
            "onHeadersReceived",
            "will-download",
            "nodeIntegrationInSubFrames",
            "updateManifestPublicKey",
            "isDestroyed()",
        ],
        "skills/desktop-security/resources/stacks/tauri.md": [
            "CVE-2026-95623",
            "scopeRedirects",
            "CVE-2026-95624",
            "CVE-2026-95625",
            "CVE-2026-95626",
            "CVE-2026-95627",
            "CVE-2026-17497",
            "Isolation Pattern",
            "register_uri_scheme_protocol",
            "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
            "ATTACH DATABASE",
        ],
        "skills/desktop-security/resources/stacks/rust-native.md": [
            "url::Url::parse",
            "u.port().is_none()",
            "cap-std",
            "RUSTSEC-2026-0257",
            "CVE-2025-68432",
            "CVE-2026-115392",
            "CVE-2026-115889",
            "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
        ],
    }
    for rel, markers in desktop_surface_checks.items():
        txt = read_text(rel)
        if not txt:
            continue
        missing = [m for m in markers if m not in txt]
        if missing:
            err(f"{rel}: missing required desktop standards/CVE markers: {', '.join(missing)}")

    linux_txt = read_text("skills/desktop-security/resources/03-linux-platform.md")
    if linux_txt and re.search(r"^\s*Exec=.*\"%[uUfF]\"", linux_txt, re.M):
        err("skills/desktop-security/resources/03-linux-platform.md: quoted %u/%U/%f/%F in .desktop Exec violates FreeDesktop spec")

    rust_native_txt = read_text("skills/desktop-security/resources/stacks/rust-native.md")
    if rust_native_txt and re.search(r"\.starts_with\(\s*\"app://", rust_native_txt):
        err("skills/desktop-security/resources/stacks/rust-native.md: unsafe wry origin prefix check (.starts_with(\"app://...\")) found; use url::Url::parse")


def check_open_redirect_guidance() -> None:
    skill = read_text("skills/web-security/SKILL.md")
    web06 = next((l for l in skill.splitlines() if l.startswith("- **WEB-06")), "")
    if "url.origin === origin" not in web06 or ".test(url)" in web06:
        err("skills/web-security/SKILL.md: WEB-06 must require an origin check on the resolved URL, not a regex-only check")

    res = read_text("skills/web-security/resources/06-frontend-client-web.md")
    if "resolved.pathname.startsWith('//')" not in res or "catch {" not in res:
        err("skills/web-security/resources/06-frontend-client-web.md: safeRedirectPath must fail closed on invalid URLs and reject a normalized '//' pathname")


def check_plugin_manifests() -> None:
    def load_json(rel: str):
        raw = read_text(rel)
        if not raw:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None

    def check_asset_ref(rel: str, field: str, val) -> None:
        if not isinstance(val, str) or not val.strip():
            err(f"{rel}: '{field}' must be a non-empty relative path")
            return
        if val.startswith("/") or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", val):
            err(f"{rel}: '{field}' must be a relative local path (got '{val}')")
            return
        norm = val[2:] if val.startswith("./") else val
        full = os.path.realpath(os.path.join(ROOT, norm))
        root_real = os.path.realpath(ROOT)
        if not full.startswith(root_real + os.sep) or not os.path.isfile(full):
            err(f"{rel}: '{field}' target '{val}' does not exist on disk")

    root_agy = load_json("plugin.json")
    dot_agy = load_json(".antigravity-plugin/plugin.json")
    for rel, data in (("plugin.json", root_agy), (".antigravity-plugin/plugin.json", dot_agy)):
        if not isinstance(data, dict):
            continue
        if "skills" in data:
            err(f"{rel}: omit 'skills' when using the default skills/ directory (Antigravity auto-loads skills/)")
        for req in ("$schema", "displayName", "logo", "suggestedPrompts", "license", "homepage", "keywords"):
            if req not in data:
                err(f"{rel}: missing recommended Antigravity manifest field '{req}'")
        if "logo" in data:
            check_asset_ref(rel, "logo", data["logo"])
            if isinstance(data["logo"], str) and data["logo"].startswith("./"):
                err(f"{rel}: Antigravity 'logo' should use 'assets/...' without leading './'")
        prompts = data.get("suggestedPrompts")
        if not isinstance(prompts, list) or not (1 <= len(prompts) <= 3):
            err(f"{rel}: 'suggestedPrompts' must contain 1 to 3 prompts")
    if isinstance(root_agy, dict) and isinstance(dot_agy, dict) and root_agy != dot_agy:
        err("plugin.json and .antigravity-plugin/plugin.json are out of sync")

    codex_mkt = load_json(".agents/plugins/marketplace.json")
    if isinstance(codex_mkt, dict):
        if not isinstance(codex_mkt.get("interface"), dict) or not codex_mkt["interface"].get("displayName"):
            err(".agents/plugins/marketplace.json: missing interface.displayName")
        for idx, plug in enumerate(codex_mkt.get("plugins", [])):
            src = plug.get("source")
            if not isinstance(src, dict) or src.get("source") != "local" or not src.get("path"):
                err(f".agents/plugins/marketplace.json: plugins[{idx}].source must be object {{source: 'local', path: './'}}")
            if not isinstance(plug.get("policy"), dict) or not plug.get("category"):
                err(f".agents/plugins/marketplace.json: plugins[{idx}] missing policy or category")

    strict_plugins = (
        ".claude-plugin/plugin.json",
        ".codex-plugin/plugin.json",
        ".cursor-plugin/plugin.json",
        ".cline-plugin/plugin.json",
        ".kimi-plugin/plugin.json",
        ".qoder-plugin/plugin.json",
    )
    for rel in strict_plugins:
        data = load_json(rel)
        if not isinstance(data, dict):
            continue
        author = data.get("author")
        if not isinstance(author, dict) or not author.get("name"):
            err(f"{rel}: 'author' must be an object with 'name'")
        skills = data.get("skills")
        if not isinstance(skills, str) or skills.rstrip("/") != "./skills":
            err(f"{rel}: 'skills' must be directory string './skills' or './skills/' (got {skills!r})")

    codex = load_json(".codex-plugin/plugin.json")
    if isinstance(codex, dict):
        iface = codex.get("interface")
        if not isinstance(iface, dict):
            err(".codex-plugin/plugin.json: missing 'interface' block")
        else:
            for req in ("displayName", "logo", "composerIcon", "defaultPrompt", "category", "capabilities"):
                if req not in iface:
                    err(f".codex-plugin/plugin.json: interface missing '{req}'")
            for img_field in ("logo", "composerIcon"):
                if img_field in iface:
                    check_asset_ref(".codex-plugin/plugin.json", f"interface.{img_field}", iface[img_field])

    cursor = load_json(".cursor-plugin/plugin.json")
    if isinstance(cursor, dict):
        for req in ("displayName", "logo", "homepage", "keywords"):
            if req not in cursor:
                err(f".cursor-plugin/plugin.json: missing '{req}'")
        if "logo" in cursor:
            check_asset_ref(".cursor-plugin/plugin.json", "logo", cursor["logo"])

    gemini = load_json("gemini-extension.json")
    if isinstance(gemini, dict) and "skills" in gemini:
        err("gemini-extension.json: 'skills' is not a valid Gemini CLI extension key (skills/ is auto-discovered)")

    claude_mkt = load_json(".claude-plugin/marketplace.json")
    if isinstance(claude_mkt, dict):
        for idx, plug in enumerate(claude_mkt.get("plugins", [])):
            if plug.get("strict") is not True:
                err(f".claude-plugin/marketplace.json: plugins[{idx}] must set 'strict': true")
            if "skills" in plug:
                err(f".claude-plugin/marketplace.json: plugins[{idx}] must not duplicate 'skills' declared in plugin.json")

    omp_mkt = load_json(".omp-plugin/marketplace.json")
    if isinstance(omp_mkt, dict):
        for req in ("version", "description", "owner"):
            if req not in omp_mkt:
                err(f".omp-plugin/marketplace.json: missing '{req}'")
        for idx, plug in enumerate(omp_mkt.get("plugins", [])):
            if plug.get("skills") != ["./skills"]:
                err(f".omp-plugin/marketplace.json: plugins[{idx}].skills must be ['./skills']")


def main() -> int:
    web = check_frontmatter("skills/web-security/SKILL.md", "web-security")
    mob = check_frontmatter("skills/mobile-security/SKILL.md", "mobile-security")
    dsk = check_frontmatter("skills/desktop-security/SKILL.md", "desktop-security")

    check_sequential_rules("skills/web-security/SKILL.md", web, "SEC", 37)
    check_sequential_rules("skills/web-security/SKILL.md", web, "WEB", 7)
    check_sequential_rules("skills/mobile-security/SKILL.md", mob, "MOB", 16)
    check_sequential_rules("skills/desktop-security/SKILL.md", dsk, "DSK", 16)

    check_resources_and_baselines()
    check_resource_structure()
    check_standards_coverage()
    check_mobile_standards_coverage()
    check_desktop_standards_coverage()
    check_no_hardcoded_versions()
    check_budgets_and_stoplines()
    check_open_redirect_guidance()
    check_plugin_manifests()
    check_version_sync()

    if ERRORS:
        print("VALIDATION FAILED:")
        for e in ERRORS:
            print(f"  - {e}")
        return 1

    print(
        "PASS: All 3 platform skills (web: SEC-01..37 + WEB-01..07, mobile: MOB-01..16, "
        "desktop: DSK-01..16), 23 deep-dive resources, 5 web standards (API1-10, ASVS L1-L3, "
        "25/25 CWE Top 25, SLSA v1.2/SBOM/VEX, NIST SSDF), mobile standards (Mobile Top 10:2024 "
        "M1-M10, MASVS v2.1 / MASWE v1.0, CWE), desktop standards (OWASP Desktop Top 10 DA1-DA10, "
        "CWE, NIST SSDF, SLSA v1.2), baselines.json, and 12 plugin manifests validated."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
