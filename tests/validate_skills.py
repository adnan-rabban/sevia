#!/usr/bin/env python3
"""Validates all sevia skills (web, mobile, desktop, cloud, data), sequential rule IDs, resources, baselines.json, and plugin manifests."""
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
        desc_val = None
        if desc_m:
            raw_desc = desc_m.group(1).strip()
            if raw_desc in (">", ">-", "|", "|-"):
                fm_lines = fm.splitlines()
                start_line = fm[: desc_m.start()].count("\n") + 1
                block_lines = []
                for cont in fm_lines[start_line:]:
                    if cont.startswith((" ", "\t")):
                        block_lines.append(cont.strip())
                    elif not cont.strip():
                        block_lines.append("")
                    else:
                        break
                desc_val = " ".join(part for part in block_lines if part).strip()
            else:
                desc_val = raw_desc.strip("'\"")

    if name_val != expected_name:
        err(f"{rel}: frontmatter name mismatch (expected '{expected_name}')")
    if not isinstance(desc_val, str) or len(desc_val.strip()) < 30:
        err(f"{rel}: frontmatter description missing or too short")
    return text


def check_sequential_rules(rel: str, text: str, prefix: str, count: int) -> None:
    matches = list(re.finditer(rf"^\s*-\s+\*\*{prefix}-(\d{{2}})\s*\((.+?)\):\*\*(.*)$", text, re.M))
    found = [m.group(1) for m in matches]
    expected = [f"{i:02d}" for i in range(1, count + 1)]
    if found != expected:
        err(
            f"{rel}: rule IDs out of order or incomplete for {prefix}-01..{prefix}-{count:02d} "
            f"(got {len(found)} items: {found[:5]}...{found[-5:]})"
        )
        return
    # Guard against empty or truncated rule body text (not just heading preservation)
    for idx, m in enumerate(matches):
        block_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        body = text[m.end(2) + 4 : block_end].strip()
        if len(body) < 40:
            err(f"{rel}: rule {prefix}-{m.group(1)} body text too short ({len(body)} chars; min 40)")


def check_version_sync() -> None:
    pkg_raw = read_text("package.json")
    if not pkg_raw:
        return
    try:
        pkg = json.loads(pkg_raw)
    except json.JSONDecodeError as exc:
        err(f"package.json: invalid JSON ({exc})")
        return
    if not isinstance(pkg, dict):
        err("package.json: root must be a JSON object")
        return
    ver = pkg.get("version")
    if not ver:
        err("package.json: missing version")
        return

    expected_skill_names = (
        "sevia-web-security",
        "sevia-mobile-security",
        "sevia-desktop-security",
        "sevia-cloud-security",
        "sevia-data-security",
    )
    pkg_desc = str(pkg.get("description") or "")
    pkg_kw = set(pkg.get("keywords") or [])
    for sname in expected_skill_names:
        if sname not in pkg_desc:
            err(f"package.json: description must mention {sname}")
        if sname not in pkg_kw:
            err(f"package.json: keywords must include {sname}")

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
    versionless_manifests = {".agents/plugins/marketplace.json"}
    for rel in manifests:
        raw = read_text(rel)
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            err(f"{rel}: invalid JSON ({exc})")
            continue
        if not isinstance(data, dict):
            err(f"{rel}: root must be a JSON object")
            continue
        has_version = False
        if "version" in data:
            has_version = True
            if data["version"] != ver:
                err(f"{rel}: version {data['version']} != package.json {ver}")
        if "description" in data and isinstance(data["description"], str):
            for sname in expected_skill_names:
                if sname not in data["description"]:
                    err(f"{rel}: description must mention {sname}")
        if "metadata" in data and isinstance(data["metadata"], dict):
            if "version" in data["metadata"]:
                has_version = True
                if data["metadata"].get("version") != ver:
                    err(f"{rel}: metadata.version != {ver}")
            if isinstance(data["metadata"].get("description"), str):
                for sname in expected_skill_names:
                    if sname not in data["metadata"]["description"]:
                        err(f"{rel}: metadata.description must mention {sname}")
        for plug in data.get("plugins", []):
            if isinstance(plug, dict):
                if "version" in plug:
                    has_version = True
                    if plug["version"] != ver:
                        err(f"{rel}: plugin entry version {plug['version']} != {ver}")
                if isinstance(plug.get("description"), str):
                    for sname in expected_skill_names:
                        if sname not in plug["description"]:
                            err(f"{rel}: plugin entry description must mention {sname}")
        if rel not in versionless_manifests and not has_version:
            err(f"{rel}: missing version field (expected {ver})")

    for sname, guard_name in (
        ("sevia-web-security", "audit-guard.cjs"),
        ("sevia-mobile-security", "mobile-guard.cjs"),
        ("sevia-desktop-security", "desktop-guard.cjs"),
        ("sevia-cloud-security", "cloud-guard.cjs"),
        ("sevia-data-security", "data-guard.cjs"),
    ):
        skill_rel = f"skills/{sname}/SKILL.md"
        skill_txt = read_text(skill_rel)
        if skill_txt and f"Part of **sevia** (`v{ver}`)" not in skill_txt:
            err(f"{skill_rel}: banner version mismatch (expected 'Part of **sevia** (`v{ver}`)')")
        guard_rel = f"skills/{sname}/scripts/{guard_name}"
        guard_txt = read_text(guard_rel)
        if guard_txt and f"(sevia v{ver})" not in guard_txt[:400]:
            err(f"{guard_rel}: header version mismatch (expected '(sevia v{ver})')")

    cl = read_text("CHANGELOG.md")
    if cl:
        m = re.search(r"^##\s+\[(\d+\.\d+\.\d+)\]", cl, re.M)
        if not m or m.group(1) != ver:
            err(f"CHANGELOG.md: latest version {m.group(1) if m else 'none'} != package.json {ver}")
        for label, count in (
            ("web-security", 44),
            ("mobile-security", 16),
            ("desktop-security", 16),
            ("cloud-security", 16),
            ("data-security", 16),
        ):
            if not re.search(rf"`(?:sevia-)?{label}`:\s*{count}\s+rules", cl):
                err(f"CHANGELOG.md: expected '`sevia-{label}`: {count} rules' (or historical '`{label}`')")

    targets = read_text("cli/targets.mjs")
    if targets:
        for label, count in (
            ("sevia-web-security", 44),
            ("sevia-mobile-security", 16),
            ("sevia-desktop-security", 16),
            ("sevia-cloud-security", 16),
            ("sevia-data-security", 16),
        ):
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
        "references/security-tdd.md",
        "references/standards-mapping.md",
        "stacks/baas-nextjs-payments.md",
        "stacks/ssr-metaframeworks.md",
        "stacks/rust.md",
        "stacks/java.md",
        "stacks/python.md",
        "stacks/go.md",
        "stacks/php.md",
        "domains/ecommerce-anti-abuse.md",
        "domains/b2b-client-iam.md",
        "domains/fintech-banking.md",
    ]
    stale_refs = (
        "06-vibecoder",
        "06-baas-nextjs-payments.md",
        "07-frontend-client-web.md",
        "08-rust-backend.md",
    )
    for fname in expected_web_resources:
        rel = f"skills/sevia-web-security/resources/{fname}"
        txt = read_text(rel)
        for stale in stale_refs:
            if stale in txt:
                err(f"{rel}: stale reference to {stale}")

    web_skill_txt = read_text("skills/sevia-web-security/SKILL.md")
    for stale in stale_refs:
        if stale in web_skill_txt:
            err(f"skills/sevia-web-security/SKILL.md: stale reference to {stale}")
    if "resources/domains/*.md" not in web_skill_txt:
        err("skills/sevia-web-security/SKILL.md: missing conditional routing row for resources/domains/*.md")
    if "resources/references/security-tdd.md" not in web_skill_txt:
        err("skills/sevia-web-security/SKILL.md: missing routing row for resources/references/security-tdd.md")
    if "resources/references/standards-mapping.md" not in web_skill_txt:
        err("skills/sevia-web-security/SKILL.md: missing routing row for resources/references/standards-mapping.md")

    expected_mobile_resources = [
        "01-android-platform.md",
        "02-ios-platform.md",
        "stacks/react-native-expo.md",
        "stacks/flutter.md",
        "stacks/kotlin-multiplatform.md",
        "stacks/ionic-capacitor.md",
        "stacks/native-ffi-rust-cpp.md",
        "domains/mobile-fintech-kyc.md",
        "domains/mobile-offline-enterprise.md",
        "domains/mobile-superapp-ota.md",
    ]
    for fname in expected_mobile_resources:
        rel = f"skills/sevia-mobile-security/resources/{fname}"
        txt = read_text(rel)
        if "01-android-ios-deep-dive.md" in txt:
            err(f"{rel}: stale reference to 01-android-ios-deep-dive.md")

    mob_skill_txt = read_text("skills/sevia-mobile-security/SKILL.md")
    if "01-android-ios-deep-dive.md" in mob_skill_txt:
        err("skills/sevia-mobile-security/SKILL.md: stale reference to 01-android-ios-deep-dive.md")
    if "resources/domains/*.md" not in mob_skill_txt:
        err("skills/sevia-mobile-security/SKILL.md: missing conditional routing row for resources/domains/*.md")

    expected_desktop_resources = [
        "01-windows-platform.md",
        "02-macos-platform.md",
        "03-linux-platform.md",
        "stacks/electron.md",
        "stacks/tauri.md",
        "stacks/rust-native.md",
        "stacks/dotnet-desktop.md",
        "stacks/qt-desktop.md",
        "stacks/wails-go.md",
        "stacks/python-jvm-desktop.md",
        "domains/local-ai-mcp.md",
    ]
    for fname in expected_desktop_resources:
        rel = f"skills/sevia-desktop-security/resources/{fname}"
        txt = read_text(rel)
        if "01-electron-tauri-native-deep-dive.md" in txt:
            err(f"{rel}: stale reference to 01-electron-tauri-native-deep-dive.md")

    dsk_skill_txt = read_text("skills/sevia-desktop-security/SKILL.md")
    if "01-electron-tauri-native-deep-dive.md" in dsk_skill_txt:
        err("skills/sevia-desktop-security/SKILL.md: stale reference to 01-electron-tauri-native-deep-dive.md")
    if "resources/domains/local-ai-mcp.md" not in dsk_skill_txt:
        err("skills/sevia-desktop-security/SKILL.md: missing conditional routing row for resources/domains/local-ai-mcp.md")

    expected_cloud_resources = [
        "01-iam-identity-secrets.md",
        "02-network-storage-ingress.md",
        "03-kubernetes-containers.md",
        "stacks/terraform-iac.md",
        "stacks/gcp-azure-multicloud.md",
        "stacks/ci-cd-gitops.md",
    ]
    for fname in expected_cloud_resources:
        read_text(f"skills/sevia-cloud-security/resources/{fname}")

    cld_skill_txt = read_text("skills/sevia-cloud-security/SKILL.md")

    expected_data_resources = [
        "01-postgresql-mysql-hardening.md",
        "02-nosql-cache-vector-security.md",
        "03-encryption-backups-audit.md",
        "stacks/migrations-orm-pools.md",
        "stacks/warehouses-streaming-dlp.md",
        "domains/privacy-by-code-pdp-gdpr.md",
    ]
    for fname in expected_data_resources:
        read_text(f"skills/sevia-data-security/resources/{fname}")

    dat_skill_txt = read_text("skills/sevia-data-security/SKILL.md")

    skill_expected_map = (
        ("sevia-web-security", web_skill_txt, expected_web_resources),
        ("sevia-mobile-security", mob_skill_txt, expected_mobile_resources),
        ("sevia-desktop-security", dsk_skill_txt, expected_desktop_resources),
        ("sevia-cloud-security", cld_skill_txt, expected_cloud_resources),
        ("sevia-data-security", dat_skill_txt, expected_data_resources),
    )
    for skill_name, skill_txt, expected_list in skill_expected_map:
        skill_root = os.path.join(ROOT, "skills", skill_name)
        res_dir = os.path.join(skill_root, "resources")
        actual_res = sorted(
            os.path.relpath(p, res_dir).replace("\\", "/")
            for p in glob.glob(os.path.join(res_dir, "**", "*.md"), recursive=True)
        )
        unlisted = sorted(set(actual_res) - set(expected_list))
        if unlisted:
            err(f"skills/{skill_name}/resources: unlisted resource files not tracked in validate_skills.py: {', '.join(unlisted)}")
        for ref in sorted(set(re.findall(r"resources/[A-Za-z0-9_./-]+\.md", skill_txt))):
            if not os.path.isfile(os.path.join(skill_root, ref)):
                err(f"skills/{skill_name}/SKILL.md: referenced resource does not exist on disk: {ref}")

    seen_baseline_pkgs: dict[str, str] = {}
    for skill_name, skill_txt, _expected_list in skill_expected_map:
        b_rel = f"skills/{skill_name}/baselines.json"
        if "baselines.json" not in skill_txt:
            err(f"skills/{skill_name}/SKILL.md: missing reference to baselines.json")
        b_raw = read_text(b_rel)
        if not b_raw:
            continue
        try:
            b = json.loads(b_raw)
            for key in ("schema_version", "last_updated", "freshness_policy", "ecosystems"):
                if key not in b:
                    err(f"{b_rel}: missing top-level key '{key}'")
            fp = b.get("freshness_policy")
            if isinstance(fp, dict):
                if not isinstance(fp.get("stale_after_days"), int) or fp.get("stale_after_days", 0) <= 0:
                    err(f"{b_rel}: freshness_policy.stale_after_days must be a positive integer")
                if not isinstance(fp.get("precedence"), list) or not fp.get("precedence"):
                    err(f"{b_rel}: freshness_policy.precedence must be a non-empty list")
                if not isinstance(fp.get("floor_semantics"), str) or not fp.get("floor_semantics").strip():
                    err(f"{b_rel}: freshness_policy.floor_semantics must be a non-empty string")
            elif "freshness_policy" in b:
                err(f"{b_rel}: freshness_policy must be an object")
            if not isinstance(b.get("ecosystems"), dict) or not b["ecosystems"]:
                err(f"{b_rel}: ecosystems must be a non-empty object")
            else:
                for eco_name, eco_cfg in b["ecosystems"].items():
                    if not isinstance(eco_cfg, dict):
                        continue
                    pkgs = eco_cfg.get("packages")
                    if isinstance(pkgs, dict):
                        for pkg_key in pkgs:
                            owner = seen_baseline_pkgs.get(pkg_key)
                            if owner and owner != skill_name:
                                err(
                                    f"{b_rel}: duplicate package baseline '{pkg_key}' under '{eco_name}' "
                                    f"(already owned by skills/{owner}/baselines.json)"
                                )
                            else:
                                seen_baseline_pkgs[pkg_key] = skill_name
            if skill_name == "sevia-web-security":
                node_rt = b.get("ecosystems", {}).get("node", {}).get("runtime_baselines", {})
                for line in ("22_lts", "24_lts", "26_active_lts"):
                    if line not in node_rt:
                        err(f"{b_rel}: missing node runtime_baselines.{line}")
        except json.JSONDecodeError as exc:
            err(f"{b_rel}: invalid JSON ({exc})")

    read_text("skills/sevia-web-security/scripts/audit-guard.cjs")
    read_text("skills/sevia-mobile-security/scripts/mobile-guard.cjs")
    read_text("skills/sevia-desktop-security/scripts/desktop-guard.cjs")
    read_text("skills/sevia-cloud-security/scripts/cloud-guard.cjs")
    read_text("skills/sevia-data-security/scripts/data-guard.cjs")
    if "web_security_skill_dir" in mob_skill_txt or "audit-guard.cjs" in mob_skill_txt:
        err("skills/sevia-mobile-security/SKILL.md: cross-skill dependency on sevia-web-security audit-guard.cjs (use mobile-guard.cjs)")
    if "web_security_skill_dir" in dsk_skill_txt or "audit-guard.cjs" in dsk_skill_txt:
        err("skills/sevia-desktop-security/SKILL.md: cross-skill dependency on sevia-web-security audit-guard.cjs (use desktop-guard.cjs)")
    if "web_security_skill_dir" in cld_skill_txt or "audit-guard.cjs" in cld_skill_txt:
        err("skills/sevia-cloud-security/SKILL.md: cross-skill dependency on sevia-web-security audit-guard.cjs (use cloud-guard.cjs)")
    if "web_security_skill_dir" in dat_skill_txt or "audit-guard.cjs" in dat_skill_txt:
        err("skills/sevia-data-security/SKILL.md: cross-skill dependency on sevia-web-security audit-guard.cjs (use data-guard.cjs)")


def check_no_hardcoded_versions() -> None:
    def extract_versions(ecosystems_obj) -> set[str]:
        found: set[str] = set()

        def walk(obj) -> None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if k not in ("advisory_notes", "advisories", "manual_review_metadata"):
                        walk(v)
            elif isinstance(obj, list):
                for item in obj:
                    walk(item)
            elif isinstance(obj, str) and re.fullmatch(r"\d+\.\d+\.\d+(?:\.\d+)?", obj):
                found.add(obj)

        walk(ecosystems_obj)
        return found

    pkg_version = ""
    try:
        pkg_version = str(json.loads(read_text("package.json") or "{}").get("version") or "").strip()
    except json.JSONDecodeError:
        pkg_version = ""
    sevia_banner_re = (
        re.compile(rf"(?:Part of \*\*sevia\*\* \(`v{re.escape(pkg_version)}`\)|\(sevia v{re.escape(pkg_version)}\))")
        if pkg_version
        else None
    )

    all_skill_names = (
        "sevia-web-security",
        "sevia-mobile-security",
        "sevia-desktop-security",
        "sevia-cloud-security",
        "sevia-data-security",
    )
    for skill_name in all_skill_names:
        b_raw = read_text(f"skills/{skill_name}/baselines.json")
        if not b_raw:
            continue
        try:
            b = json.loads(b_raw)
        except json.JSONDecodeError:
            continue
        versions = extract_versions(b.get("ecosystems", {}))
        scan_root = os.path.join(ROOT, "skills") if skill_name == "sevia-web-security" else os.path.join(ROOT, "skills", skill_name)
        targets = sorted(
            glob.glob(os.path.join(scan_root, "**", "*.md"), recursive=True)
            + glob.glob(os.path.join(scan_root, "**", "*.cjs"), recursive=True)
        )
        for path in targets:
            with open(path, "r", encoding="utf-8") as f:
                text = f.read()
            if sevia_banner_re is not None:
                text = sevia_banner_re.sub("", text)
            rel = os.path.relpath(path, ROOT).replace("\\", "/")
            for v in sorted(versions):
                if re.search(rf"(?<!\d){re.escape(v)}(?!\d)", text):
                    err(f"{rel}: hardcoded baseline version {v} from {skill_name}/baselines.json (reference baselines.json instead)")


def check_resource_structure() -> None:
    skill_groups = {
        "sevia-web-security": (6, 6, 3),
        "sevia-mobile-security": (6, 6, 2),
        "sevia-desktop-security": (6, 6, 3),
        "sevia-cloud-security": (6, 6, 3),
        "sevia-data-security": (6, 6, 3),
    }
    # Per-file structural overrides for intentionally split/focused resources:
    # (min_patterns, min_checks, min_snippets, require_checklist)
    resource_overrides = {
        "skills/sevia-web-security/resources/05-supply-chain-cve-tdd-owasp2025.md": (5, 6, 3, True),
        "skills/sevia-web-security/resources/references/security-tdd.md": (1, 3, 2, True),
        "skills/sevia-web-security/resources/references/standards-mapping.md": (0, 0, 0, False),
    }
    for skill, (min_patterns, min_checks, min_snippets) in skill_groups.items():
        other_skills = []
        for s in skill_groups:
            if s != skill:
                other_skills.append(s)
                other_skills.append(s.removeprefix("sevia-"))
        res_dir = os.path.join(ROOT, "skills", skill, "resources")
        for path in sorted(glob.glob(os.path.join(res_dir, "**", "*.md"), recursive=True)):
            rel = os.path.relpath(path, ROOT).replace("\\", "/")
            txt = read_text(rel)
            if not txt:
                continue
            f_min_patterns, f_min_checks, f_min_snippets, require_checklist = resource_overrides.get(
                rel, (min_patterns, min_checks, min_snippets, True)
            )
            tell_n = len(re.findall(r"\*\*Tell:\*\*", txt))
            why_n = len(re.findall(r"\*\*Why:\*\*", txt))
            fix_n = len(re.findall(r"\*\*Fix:\*\*", txt))
            if tell_n < f_min_patterns or why_n < f_min_patterns or fix_n < f_min_patterns:
                err(
                    f"{rel}: structural depth below floor (Tell={tell_n}, Why={why_n}, Fix={fix_n}; min {f_min_patterns})"
                )
            if not (tell_n == why_n == fix_n):
                err(f"{rel}: unbalanced Tell/Why/Fix blocks (Tell={tell_n}, Why={why_n}, Fix={fix_n})")
            if require_checklist and not re.search(r"^## .*Checklist\b", txt, re.M):
                err(f"{rel}: missing '## ... Checklist' section")
            chk_n = len(re.findall(r"^- \[ \] ", txt, re.M))
            if chk_n < f_min_checks:
                err(f"{rel}: checklist has only {chk_n} items (min {f_min_checks})")
            fence_n = len(re.findall(r"^\s*```", txt, re.M))
            if fence_n % 2 != 0:
                err(f"{rel}: unbalanced fenced code block delimiters ({fence_n})")
            snip_n = fence_n // 2
            if snip_n < f_min_snippets:
                err(f"{rel}: code snippets below floor ({snip_n}; min {f_min_snippets})")
            for other in other_skills:
                if f"../{other}" in txt or f"skills/{other}" in txt:
                    err(f"{rel}: forbidden cross-skill file dependency on {other}")

            # Verify relative markdown links outside fenced code blocks exist within the same skill directory
            skill_root_real = os.path.realpath(os.path.join(ROOT, "skills", skill))
            prose_lines = []
            in_fence = False
            for line in txt.splitlines():
                if re.match(r"^\s*```", line):
                    in_fence = not in_fence
                    continue
                if not in_fence:
                    prose_lines.append(line)
            prose = "\n".join(prose_lines)
            for link_target in re.findall(r"(?<!!)\[[^\]]+\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)", prose):
                if link_target.startswith(("#", "http://", "https://", "mailto:", "file://")):
                    continue
                target_path = link_target.split("#", 1)[0].split("?", 1)[0]
                if not target_path:
                    continue
                resolved = os.path.realpath(os.path.join(os.path.dirname(path), target_path))
                if not (resolved == skill_root_real or resolved.startswith(skill_root_real + os.sep)):
                    err(f"{rel}: relative link '{link_target}' escapes skills/{skill}/")
                elif not os.path.isfile(resolved):
                    err(f"{rel}: broken relative link '{link_target}' (target file does not exist)")


def check_budgets_and_stoplines() -> None:
    size_caps = {
        "skills/sevia-web-security/SKILL.md": 20 * 1024,
        "skills/sevia-mobile-security/SKILL.md": 12 * 1024,
        "skills/sevia-desktop-security/SKILL.md": 12 * 1024,
        "skills/sevia-cloud-security/SKILL.md": 12 * 1024,
        "skills/sevia-data-security/SKILL.md": 12 * 1024,
    }
    for rel, max_bytes in size_caps.items():
        full = os.path.join(ROOT, rel)
        if not os.path.exists(full):
            continue
        actual = os.path.getsize(full)
        if actual > max_bytes:
            err(f"{rel}: size {actual / 1024:.2f} KB exceeds {max_bytes // 1024} KB budget cap")

    # Resource file size caps (anti-bloat guardrail) and zero-loss H3 pattern preservation on web skill
    for path in sorted(glob.glob(os.path.join(ROOT, "skills", "sevia-*-security", "resources", "**", "*.md"), recursive=True)):
        rel = os.path.relpath(path, ROOT).replace("\\", "/")
        if rel.endswith("/references/security-tdd.md"):
            cap = 4 * 1024
        elif rel.endswith("/references/standards-mapping.md"):
            cap = 14 * 1024
        elif "/resources/stacks/" in rel or "/resources/domains/" in rel:
            cap = 26 * 1024
        else:
            cap = 34 * 1024
        actual = os.path.getsize(path)
        if actual > cap:
            err(f"{rel}: size {actual / 1024:.2f} KB exceeds {cap // 1024} KB resource budget cap")

    web_h3_count = 0
    for path in sorted(glob.glob(os.path.join(ROOT, "skills", "sevia-web-security", "resources", "**", "*.md"), recursive=True)):
        txt = read_text(os.path.relpath(path, ROOT).replace("\\", "/"))
        web_h3_count += len(re.findall(r"^### ", txt, re.M))
    if web_h3_count < 130:
        err(f"skills/sevia-web-security/resources: zero-loss check failed ({web_h3_count} '### ' sections < 130 baseline from v2.3.0)")

    # Zero-loss preservation check vs v2.3.0: every one of the 108 rule IDs must exist in both
    # SKILL.md and resources/, every Tell/Why/Fix field must have non-empty body prose, and total
    # pattern counts + resource body lengths must meet v2.3.0 baselines across all 5 skills.
    v230_baselines = (
        ("sevia-web-security", (("SEC", 37), ("WEB", 7)), 126, 325000),
        ("sevia-mobile-security", (("MOB", 16),), 68, 162000),
        ("sevia-desktop-security", (("DSK", 16),), 72, 183000),
        ("sevia-cloud-security", (("CLD", 16),), 44, 95000),
        ("sevia-data-security", (("DAT", 16),), 41, 89000),
    )
    for skill_name, rule_specs, min_patterns, min_res_chars in v230_baselines:
        skill_txt = read_text(f"skills/{skill_name}/SKILL.md")
        res_paths = sorted(glob.glob(os.path.join(ROOT, "skills", skill_name, "resources", "**", "*.md"), recursive=True))
        res_texts = [read_text(os.path.relpath(p, ROOT).replace("\\", "/")) for p in res_paths]
        combined_res = "\n".join(res_texts)
        for prefix, upper in rule_specs:
            for num in range(1, upper + 1):
                rid = f"{prefix}-{num:02d}"
                if not re.search(rf"\b{re.escape(rid)}\b", skill_txt):
                    err(f"skills/{skill_name}/SKILL.md: missing v2.3.0 rule ID {rid}")
                if not re.search(rf"\b{re.escape(rid)}\b", combined_res):
                    err(f"skills/{skill_name}/resources: missing v2.3.0 rule ID {rid}")
        tell_count = len(re.findall(r"\*\*Tell:\*\*", combined_res))
        if tell_count < min_patterns:
            err(f"skills/{skill_name}/resources: pattern count {tell_count} dropped below v2.3.0 floor ({min_patterns})")
        lf_chars = len(combined_res.replace("\r\n", "\n"))
        if lf_chars < min_res_chars:
            err(f"skills/{skill_name}/resources: body size {lf_chars} chars dropped below v2.3.0 floor ({min_res_chars})")
        for p, txt in zip(res_paths, res_texts):
            rel = os.path.relpath(p, ROOT).replace("\\", "/")
            for label in ("Tell", "Why", "Fix"):
                for bm in re.finditer(rf"^- \*\*{label}:\*\*(.*(?:\n(?!- \*\*(?:Tell|Why|Fix):\*\*|## |### ).*)*)", txt, re.M):
                    body = bm.group(1).strip()
                    if len(body) < 30:
                        err(f"{rel}: **{label}:** body text too short ({len(body)} chars; min 30)")

    guard_specs = [
        (
            "skills/sevia-web-security/scripts/audit-guard.cjs",
            {"SEC": 37, "WEB": 7},
            r"const\s+RULE_LIMITS\s*=\s*\{\s*SEC:\s*37,\s*WEB:\s*7,\s*MOB:\s*16,\s*DSK:\s*16,\s*CLD:\s*16,\s*DAT:\s*16\s*\};",
            "RULE_LIMITS { SEC: 37, WEB: 7, MOB: 16, DSK: 16, CLD: 16, DAT: 16 }",
        ),
        (
            "skills/sevia-mobile-security/scripts/mobile-guard.cjs",
            {"MOB": 16},
            r"return\s+num\s*>=\s*1\s*&&\s*num\s*<=\s*16;",
            "isValidMobileRule upper bound 16",
        ),
        (
            "skills/sevia-desktop-security/scripts/desktop-guard.cjs",
            {"DSK": 16},
            r"return\s+num\s*>=\s*1\s*&&\s*num\s*<=\s*16;",
            "isValidDesktopRule upper bound 16",
        ),
        (
            "skills/sevia-cloud-security/scripts/cloud-guard.cjs",
            {"CLD": 16},
            r"return\s+num\s*>=\s*1\s*&&\s*num\s*<=\s*16;",
            "isValidCloudRule upper bound 16",
        ),
        (
            "skills/sevia-data-security/scripts/data-guard.cjs",
            {"DAT": 16},
            r"return\s+num\s*>=\s*1\s*&&\s*num\s*<=\s*16;",
            "isValidDataRule upper bound 16",
        ),
    ]
    for guard_rel, allowed_rules, limit_re, limit_desc in guard_specs:
        guard_txt = read_text(guard_rel)
        if not guard_txt:
            continue
        if not re.search(limit_re, guard_txt):
            err(f"{guard_rel}: rule-bound mismatch (expected {limit_desc})")
        m = re.search(r"const\s+RED_FLAG_RULES\s*=\s*\[(.*?)\n\];", guard_txt, re.S)
        if not m:
            err(f"{guard_rel}: could not locate RED_FLAG_RULES")
        else:
            block = m.group(1)
            rule_ids = re.findall(r"^\s*id:\s*['\"]([^'\"]+)['\"],", block, re.M)
            rule_count = len(rule_ids)
            if rule_count == 0 or rule_count > 40:
                err(f"{guard_rel}: RED_FLAG_RULES count {rule_count} outside stop-line bounds (1..40)")
            seen_ids: set[str] = set()
            for rid in rule_ids:
                if rid in seen_ids:
                    err(f"{guard_rel}: duplicate RED_FLAG_RULES id '{rid}'")
                seen_ids.add(rid)
            rule_refs = re.findall(r"^\s*rule:\s*['\"]([^'\"]+)['\"],", block, re.M)
            if len(rule_refs) != rule_count:
                err(f"{guard_rel}: RED_FLAG_RULES id/rule count mismatch ({rule_count} ids vs {len(rule_refs)} rules)")
            for rref in rule_refs:
                rm = re.fullmatch(r"([A-Z]+)-(\d{2})", rref)
                if not rm or rm.group(1) not in allowed_rules or not (1 <= int(rm.group(2)) <= allowed_rules[rm.group(1)]):
                    err(f"{guard_rel}: invalid RED_FLAG_RULES rule target '{rref}'")


def check_standards_coverage() -> None:
    res05 = "skills/sevia-web-security/resources/05-supply-chain-cve-tdd-owasp2025.md"
    res05_tdd = "skills/sevia-web-security/resources/references/security-tdd.md"
    res05_std = "skills/sevia-web-security/resources/references/standards-mapping.md"
    txt05 = read_text(res05)
    txt05_tdd = read_text(res05_tdd)
    txt05_std = read_text(res05_std)
    if txt05:
        supply_markers = [
            "SLSA v1.2",
            "Source Track",
            "CycloneDX",
            "SPDX",
            "OpenVEX",
            "gh attestation verify",
            "cosign verify-attestation",
        ]
        missing_supply = [m for m in supply_markers if m not in txt05]
        if missing_supply:
            err(f"{res05}: missing required supply-chain markers: {', '.join(missing_supply)}")

    if txt05_tdd:
        tdd_markers = ["Red-Green-Refactor", "SEC-03", "SEC-08", "SEC-24"]
        missing_tdd = [m for m in tdd_markers if m not in txt05_tdd]
        if missing_tdd:
            err(f"{res05_tdd}: missing required Security TDD markers: {', '.join(missing_tdd)}")

    if txt05_std:
        cwe_top25 = [
            79, 78, 89, 306, 284, 94, 22, 502, 416, 862, 20, 787, 918,
            287, 434, 122, 288, 269, 121, 125, 200, 863, 693, 77, 98,
        ]
        missing_cwe = [f"CWE-{cid}" for cid in cwe_top25 if not re.search(rf"\bCWE-{cid}\b", txt05_std)]
        if missing_cwe:
            err(f"{res05_std}: missing 2026 CWE Top 25 entries: {', '.join(missing_cwe)}")

        missing_api = [f"API{n}:2023" for n in range(1, 11) if not re.search(rf"\bAPI{n}:2023\b", txt05_std)]
        if missing_api:
            err(f"{res05_std}: missing OWASP API Top 10:2023 entries: {', '.join(missing_api)}")

        required_markers = [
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
            "AST01",
            "AST10",
            "A10:2025",
            "EPSS",
        ]
        missing_markers = [m for m in required_markers if m not in txt05_std]
        if missing_markers:
            err(f"{res05_std}: missing required standards markers: {', '.join(missing_markers)}")

    surface_checks = {
        "skills/sevia-web-security/resources/01-identity-access-session.md": [
            "KMS",
            "key_id",
            "AAD",
            "V11",
            "DMARC",
            "NFKC",
            "CVE-2026-134322",
            "GHSA-r7g6-jjgr-mh3q",
            "GHSA-3vm6-7667-4q5h",
        ],
        "skills/sevia-web-security/resources/02-input-api-upload-ws.md": [
            "API9:2023",
            "API10:2023",
            "415 Unsupported Media Type",
            "quarantine bucket",
            "CVE-2026-39356",
            "CVE-2025-64459",
            "GraphQL Federation",
            "CVE-2026-140250",
            "Successful Errors",
            "CVE-2026-140009",
            "CVE-2026-40175",
            "CVE-2026-101900",
        ],
        "skills/sevia-web-security/resources/03-logic-concurrency-dos-infra.md": [
            "CWE-117",
            "CWE-636",
            "A10:2025",
            "CVE-2026-154801",
            "GHSA-mw99-gmf7-9h45",
            "V16",
            "BullMQ",
            "accept_content",
            "DLQ",
            "Node.js Runtime & Sink Exposure",
            "flushHeaders",
        ],
        "skills/sevia-web-security/resources/04-ai-llm-mcp-agentic.md": [
            "SP 800-218A",
            "CVE-2026-115563",
            "AST01",
            "AST04",
            "AST05",
            "AST08",
            "AST09",
            "AST10",
            "Insecure Metadata",
            "MEMORY.md",
        ],
        "skills/sevia-web-security/resources/06-frontend-client-web.md": ["6.4.3", "11.6.1", "SAQ A", "CVE-2026-144292"],
        "skills/sevia-web-security/resources/stacks/baas-nextjs-payments.md": [
            "GHSA-4f2j-f7g9-g3gf",
            "GHSA-rq6j-fh97-5944",
            "GHSA-v3w4-h9c5-whmh",
            "CVE-2026-154801",
            "GHSA-3vm6-7667-4q5h",
            "GHSA-r7g6-jjgr-mh3q",
        ],
        "skills/sevia-web-security/resources/stacks/ssr-metaframeworks.md": [
            "createServerFn",
            "server$",
            "defineEventHandler",
            "defineAction",
            "checkOrigin",
            "set:html",
            "createCookieSessionStorage",
            "event.fetch",
            "server.cors",
            "CVE-2026-27971",
            "CVE-2026-102989",
            "CVE-2026-104846",
            "CVE-2026-33131",
            "CVE-2026-44373",
            "CVE-2026-140097",
            "CVE-2026-71319",
            "CVE-2026-71320",
            "CVE-2026-59731",
            "CVE-2026-71316",
            "CVE-2026-128118",
            "CVE-2026-112946",
            "CVE-2026-139996",
        ],
        "skills/sevia-web-security/resources/stacks/php.md": [
            "CVE-2026-151726",
            "CVE-2026-149603",
            "CVE-2026-149628",
            "CVE-2026-149632",
            "PKSA-m2sm-vwsc-j9wy",
            "CWE-98",
            "CVE-2026-156287",
        ],
        "skills/sevia-web-security/resources/stacks/java.md": [
            "CVE-2026-118028",
            "CWE-698",
            "RewriteValve",
        ],
        "skills/sevia-web-security/resources/stacks/python.md": [
            "CVE-2026-132092",
            "CVE-2025-64459",
            "CVE-2026-102268",
            "CVE-2026-103001",
        ],
        "skills/sevia-web-security/resources/domains/ecommerce-anti-abuse.md": [
            "OAT-005",
            "OAT-010",
            "OAT-021",
            "6.4.3",
            "11.6.1",
            "/64",
        ],
        "skills/sevia-web-security/resources/domains/b2b-client-iam.md": [
            "RFC 7643",
            "RFC 7644",
            "logout+jwt",
            "RFC 8417",
            "RFC 9493",
            "authz_version",
        ],
        "skills/sevia-web-security/resources/domains/fintech-banking.md": [
            "FAPI 2.0",
            "RFC 9126",
            "RFC 9449",
            "RFC 8705",
            "RFC 9207",
            "Dynamic Linking",
            "approver_id <> initiator_id",
        ],
        "skills/sevia-mobile-security/resources/01-android-platform.md": [
            "FirebaseMessaging",
            "ACTION_NDEF_DISCOVERED",
            "LE Secure Connections",
            "LiteRT",
            "SMS Retriever",
            "READ_SMS",
            "3 hours",
            "Encrypted Client Hello",
        ],
        "skills/sevia-mobile-security/resources/02-ios-platform.md": [
            "UNNotificationServiceExtension",
            "CoreNFC",
            "writeEncryptionRequired",
            "mlmodelkey",
        ],
        "skills/sevia-mobile-security/resources/stacks/kotlin-multiplatform.md": [
            "ktor-client-okhttp",
            "ktor-client-darwin",
            "CertificatePinner",
            "multiplatform-settings",
            "SQLDelight",
        ],
        "skills/sevia-mobile-security/resources/stacks/ionic-capacitor.md": [
            "CVE-2026-103922",
            "GHSA-7h4g-wwcm-g79w",
            "GHSA-jjx3-p5hf-mvvc",
            "_capacitor_http_interceptor_",
            "android.net.Uri.parse",
            "allowNavigation",
            "limitsNavigationsToAppBoundDomains",
            "@CapacitorPlugin",
        ],
        "skills/sevia-mobile-security/resources/domains/mobile-fintech-kyc.md": [
            "ISO/IEC 30107-3",
            "Location.isMock",
            "isSimulatedBySoftware",
            "Device Recall",
        ],
        "skills/sevia-mobile-security/resources/domains/mobile-offline-enterprise.md": [
            "SQLCipher",
            "PRAGMA cipher_memory_security",
            "-wal",
            "Fastlane Match",
            "RestrictionsManager",
            "com.apple.configuration.managed",
        ],
        "skills/sevia-mobile-security/resources/domains/mobile-superapp-ota.md": [
            "Shorebird",
            "patch_verification: strict",
            "--no-patch-signing",
            "WKWebsiteDataStore",
            "Ed25519",
        ],
        "skills/sevia-desktop-security/resources/stacks/dotnet-desktop.md": [
            "BinaryFormatter",
            "TypeNameHandling",
            "XamlReader.Load",
            "ArgumentList",
            "Velopack",
        ],
        "skills/sevia-desktop-security/resources/stacks/qt-desktop.md": [
            "QtWebEngine",
            "QWebChannel",
            "LocalContentCanAccessRemoteUrls",
            "QProcess",
            "QtKeychain",
        ],
        "skills/sevia-desktop-security/resources/stacks/wails-go.md": [
            "CVE-2026-136628",
            "GHSA-vfcr-9mmf-hc6m",
            "CVE-2026-34157",
            "GHSA-c8qg-xhgr-798r",
            "os.OpenRoot",
            "BrowserOpenURL",
        ],
        "skills/sevia-desktop-security/resources/01-windows-platform.md": [
            "CVE-2025-50173",
            "SecureRepairAllowlist",
            "App Control for Business",
        ],
        "skills/sevia-desktop-security/resources/domains/local-ai-mcp.md": [
            ".mcp.json",
            "OLLAMA_HOST",
            "OLLAMA_ORIGINS",
            "ASI01",
            "ASI06",
            "AST01",
            "AST04",
            "AST05",
            "AST08",
            "AST09",
            "AST10",
            "MEMORY.md",
            "SOUL.md",
            "~/.ssh",
        ],
    }
    for rel, markers in surface_checks.items():
        txt = read_text(rel)
        if not txt:
            continue
        missing = [m for m in markers if m not in txt]
        if missing:
            err(f"{rel}: missing required standards markers: {', '.join(missing)}")


def check_mobile_standards_coverage() -> None:
    mob_skill = read_text("skills/sevia-mobile-security/SKILL.md")
    if mob_skill:
        missing_skill = [
            m
            for m in ("MASVS v2.1", "MASWE v1.0", "Mobile Top 10:2024", "Evidence Rule")
            if m not in mob_skill
        ]
        if missing_skill:
            err(f"skills/sevia-mobile-security/SKILL.md: missing required mobile standards markers: {', '.join(missing_skill)}")

    os_crosswalk_files = [
        "skills/sevia-mobile-security/resources/01-android-platform.md",
        "skills/sevia-mobile-security/resources/02-ios-platform.md",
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
        "skills/sevia-mobile-security/resources/01-android-platform.md": [
            "removeLaunchSecurityProtection",
            "USE_LOOPBACK_INTERFACE",
            "ACCESS_LOCAL_NETWORK",
            "AdvancedProtectionManager",
            "System.load()",
            "Certificate Transparency",
            "Encrypted Client Hello",
            "static final",
            "AuthTabIntent",
            "dynamic_app_link_components",
            "CVE-2026-38093",
            "CredentialManager",
            "appAccessRiskVerdict",
            "Device Recall",
            "MAS-L1",
            "MAS-L2",
            "MAS-R",
            "MAS-P",
            "MAS-EUDIW",
        ],
        "skills/sevia-mobile-security/resources/02-ios-platform.md": [
            "checked-allocations",
            "CryptoKit",
            "XWingMLKEM768X25519",
            "CVE-2026-114015",
            "IntentAuthenticationPolicy",
            "requiresLocalDeviceAuthentication",
            "ASAuthorizationPlatformPublicKeyCredentialProvider",
            "webcredentials:",
            "MAS-L1",
            "MAS-L2",
            "MAS-R",
            "MAS-P",
            "MAS-EUDIW",
        ],
        "skills/sevia-mobile-security/resources/stacks/react-native-expo.md": [
            "CVE-2025-11953",
            "CVE-2025-55182",
            "CVE-2026-130629",
            "CVE-2026-130590",
            "CVE-2026-138378",
            "GHSA-4wq4-2ppv-q3hg",
            "trustedOrigins",
            "new URL(",
        ],
        "skills/sevia-mobile-security/resources/stacks/flutter.md": [
            "CVE-2026-27704",
            "CVE-2026-38093",
            "Uri.tryParse(",
        ],
        "skills/sevia-mobile-security/resources/stacks/native-ffi-rust-cpp.md": [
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
            err('skills/sevia-mobile-security/SKILL.md: MOB-15 must not recommend launchMode="singleTask" (it is a task hijacking precondition, not a mitigation)')

    # Regression guard: WebView origin checks across ALL mobile resources must use URL/Uri parsing, never prefix .startsWith('https://...')
    for full in sorted(glob.glob(os.path.join(ROOT, "skills", "sevia-mobile-security", "resources", "**", "*.md"), recursive=True)):
        rel = os.path.relpath(full, ROOT).replace("\\", "/")
        txt = read_text(rel)
        if txt and re.search(r"\.startsWith\(\s*['\"]https://", txt):
            err(f"{rel}: unsafe WebView origin prefix check (.startsWith('https://...')) found; use URL/Uri parsing")


def check_desktop_standards_coverage() -> None:
    dsk_skill = read_text("skills/sevia-desktop-security/SKILL.md")
    if dsk_skill:
        missing_skill = [
            m
            for m in ("OWASP Desktop App Security Top 10", "DA1", "DA10", "CWE Top 25", "SP 800-218", "SLSA", "Evidence Rule")
            if m not in dsk_skill
        ]
        if missing_skill:
            err(f"skills/sevia-desktop-security/SKILL.md: missing required desktop standards markers: {', '.join(missing_skill)}")

    os_crosswalk_files = [
        "skills/sevia-desktop-security/resources/01-windows-platform.md",
        "skills/sevia-desktop-security/resources/02-macos-platform.md",
        "skills/sevia-desktop-security/resources/03-linux-platform.md",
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
        "skills/sevia-desktop-security/resources/01-windows-platform.md": [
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
            "CustomAction",
            'Impersonate="no"',
            "CVE-2024-24576",
            "GHSA-c8qg-xhgr-798r",
        ],
        "skills/sevia-desktop-security/resources/02-macos-platform.md": [
            "MIE",
            "EMTE",
            "checked-allocations",
            "NSLocalNetworkUsageDescription",
            "NSAllowsArbitraryLoads",
            "CVE-2025-10015",
            "CVE-2025-43288",
            "CVE-2026-114015",
            "GHSA-rw5q-p75w-q253",
            "GHSA-gcjm-h3jh-p2vc",
            "GHSA-gp69-q8j4-86h7",
            "CVE-2026-137938",
            "CVE-2026-137939",
            "org.nspasteboard.ConcealedType",
            "NSWindow.sharingType",
            "osascript",
            "SMAppService",
            "LaunchAgents",
            "setCodeSigningRequirement",
            "kSecUseDataProtectionKeychain",
        ],
        "skills/sevia-desktop-security/resources/03-linux-platform.md": [
            "org.freedesktop.portal.Secret",
            "CVE-2026-34078",
            "CVE-2026-40354",
            "CVE-2026-55888",
            "CVE-2026-55889",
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
            "AppImageUpdate",
            "send_destination",
            "GTK_MODULES",
            "Full RELRO",
            "Exec=/usr/bin/myapp -- %u",
        ],
        "skills/sevia-desktop-security/resources/stacks/electron.md": [
            "GHSA-5q23-9fhh-mfv4",
            "GHSA-9qg3-w338-qgj3",
            "GHSA-9vrx-2w5f-5mw4",
            "CVE-2026-34769",
            "CVE-2026-34773",
            "CVE-2026-54673",
            "CVE-2026-102677",
            "CVE-2026-115570",
            "utilityProcess",
            "remote-debugging-port",
            "onHeadersReceived",
            "will-download",
            "nodeIntegrationInSubFrames",
            "updateManifestPublicKey",
            "isDestroyed()",
        ],
        "skills/sevia-desktop-security/resources/stacks/tauri.md": [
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
        "skills/sevia-desktop-security/resources/stacks/rust-native.md": [
            "url::Url::parse",
            "u.port().is_none()",
            "cap-std",
            "RUSTSEC-2026-0257",
            "RUSTSEC-2026-0691",
            "RUSTSEC-2026-0692",
            "RUSTSEC-2026-0693",
            "CVE-2025-68432",
            "CVE-2026-115392",
            "CVE-2026-115889",
            "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
        ],
        "skills/sevia-desktop-security/resources/stacks/python-jvm-desktop.md": [
            "NullKeyring",
            "FailKeyring",
            "java.net.URI",
            "QWebChannel",
            "jpackage",
        ],
        "skills/sevia-desktop-security/resources/domains/local-ai-mcp.md": [
            "AST01",
            "AST02",
            "AST03",
            "AST05",
            "AST06",
            "AST07",
            "AST10",
            "ASI06",
            "MEMORY.md",
            "OLLAMA_ORIGINS",
        ],
    }
    for rel, markers in desktop_surface_checks.items():
        txt = read_text(rel)
        if not txt:
            continue
        missing = [m for m in markers if m not in txt]
        if missing:
            err(f"{rel}: missing required desktop standards/CVE markers: {', '.join(missing)}")

    linux_txt = read_text("skills/sevia-desktop-security/resources/03-linux-platform.md")
    if linux_txt and re.search(r"^\s*Exec=.*\"%[uUfF]\"", linux_txt, re.M):
        err("skills/sevia-desktop-security/resources/03-linux-platform.md: quoted %u/%U/%f/%F in .desktop Exec violates FreeDesktop spec")

    rust_native_txt = read_text("skills/sevia-desktop-security/resources/stacks/rust-native.md")
    if rust_native_txt and re.search(r"\.starts_with\(\s*\"app://", rust_native_txt):
        err("skills/sevia-desktop-security/resources/stacks/rust-native.md: unsafe wry origin prefix check (.starts_with(\"app://...\")) found; use url::Url::parse")


def check_cloud_standards_coverage() -> None:
    cld_skill = read_text("skills/sevia-cloud-security/SKILL.md")
    if cld_skill:
        missing_skill = [
            m
            for m in ("OWASP Kubernetes Top 10", "K01", "K10", "NSA-CISA", "CIS Benchmarks", "SLSA", "SP 800-218", "Evidence Rule")
            if m not in cld_skill
        ]
        if missing_skill:
            err(f"skills/sevia-cloud-security/SKILL.md: missing required cloud standards markers: {', '.join(missing_skill)}")

    k8s_txt = read_text("skills/sevia-cloud-security/resources/03-kubernetes-containers.md")
    if k8s_txt:
        missing_k = [f"K{n:02d}" for n in range(1, 11) if not re.search(rf"\bK{n:02d}\b", k8s_txt)]
        if missing_k:
            err(f"skills/sevia-cloud-security/resources/03-kubernetes-containers.md: missing OWASP K8s Top 10 entries: {', '.join(missing_k)}")

    cloud_surface_checks = {
        "skills/sevia-cloud-security/resources/01-iam-identity-secrets.md": [
            "http_tokens",
            "IMDSv2",
            "Workload Identity",
            "repository_owner_id",
            "sts:ExternalId",
            "External Secrets Operator",
            "CVE-2026-26287",
            "CMEK",
        ],
        "skills/sevia-cloud-security/resources/02-network-storage-ingress.md": [
            "aws_s3_bucket_public_access_block",
            "public_access_prevention",
            "allow_nested_items_to_be_public",
            "publicly_accessible",
            "authorization_type",
            "CloudTrail",
            "PrivateLink",
        ],
        "skills/sevia-cloud-security/resources/03-kubernetes-containers.md": [
            "Pod Security Standards",
            "automountServiceAccountToken",
            "cluster-admin",
            "NetworkPolicy",
            "CVE-2025-1974",
            "CVE-2026-24512",
            "CVE-2026-114640",
            "CVE-2026-151720",
            "CVE-2026-156993",
            "GHSA-7jrj-346p-74mh",
            "GHSA-fcfr-fr8g-qjqv",
            "Gateway API",
            "Cosign",
            "CVE-2026-17106",
        ],
        "skills/sevia-cloud-security/resources/stacks/terraform-iac.md": [
            "OpenTofu",
            "encryption",
            "ephemeral",
            "password_wo",
            ".terraform.lock.hcl",
            "CVE-2026-74797",
            "CVE-2026-87006",
            "GHSA-fcgm-g35j-h6rw",
            "GHSA-3mc8-9hxh-qf8w",
            "bastion_host_key",
            "allowBlobPublicAccess",
        ],
        "skills/sevia-cloud-security/resources/stacks/gcp-azure-multicloud.md": [
            "rbac_authorization_enabled",
            "purge_protection_enabled",
            "local_account_disabled",
            "Workload Identity Federation",
            "public_access_prevention",
        ],
        "skills/sevia-cloud-security/resources/stacks/ci-cd-gitops.md": [
            "pull_request_target",
            "workflow_run",
            "CVE-2025-30066",
            "CVE-2025-54416",
            "CVE-2026-42880",
            "CVE-2026-159571",
            "GHSA-fjhc-m6c2-3224",
            "CVE-2026-159580",
            "GHSA-hr74-g9pw-j38m",
            "CVE-2026-159575",
            "GHSA-mwcp-qpcg-fr7c",
            "DOCKER_TLS_CERTDIR",
            "AppProject",
            "clusterResourceWhitelist",
            "SLSA",
        ],
    }
    for rel, markers in cloud_surface_checks.items():
        txt = read_text(rel)
        if not txt:
            continue
        missing = [m for m in markers if m not in txt]
        if missing:
            err(f"{rel}: missing required cloud standards/CVE markers: {', '.join(missing)}")


def check_data_standards_coverage() -> None:
    dat_skill = read_text("skills/sevia-data-security/SKILL.md")
    if dat_skill:
        missing_skill = [
            m
            for m in ("CIS Database Benchmarks", "NIST Privacy Framework", "UU PDP", "PP 33/2026", "GDPR", "PCI-DSS 4.0.1", "SP 800-218", "Evidence Rule")
            if m not in dat_skill
        ]
        if missing_skill:
            err(f"skills/sevia-data-security/SKILL.md: missing required data/privacy standards markers: {', '.join(missing_skill)}")

    data_surface_checks = {
        "skills/sevia-data-security/resources/01-postgresql-mysql-hardening.md": [
            "pg_hba.conf",
            "scram-sha-256",
            "SECURITY DEFINER",
            "SET search_path",
            "FORCE ROW LEVEL SECURITY",
            "security_invoker",
            "local_infile",
            "secure_file_priv",
            "xp_cmdshell",
            "pgaudit",
            "CVE-2026-6460",
            "CVE-2026-6471",
            "CVE-2026-6472",
            "CVE-2026-14680",
            "CVE-2026-101770",
            "CVE-2026-114952",
            "CVE-2026-151070",
            "CVE-2026-139877",
            "GHSA-3f6p-5ww8-9rcr",
            "CVE-2026-160039",
            "CVE-2026-134803",
            "CVE-2026-142224",
            "CVE-2026-132658",
        ],
        "skills/sevia-data-security/resources/02-nosql-cache-vector-security.md": [
            "protected-mode",
            "CVE-2025-49844",
            "CVE-2025-46818",
            "CVE-2026-125944",
            "CVE-2026-63639",
            "CVE-2026-56684",
            "CVE-2026-130822",
            "CVE-2026-21863",
            "CVE-2026-158720",
            "CVE-2026-82067",
            "CVE-2026-118383",
            "CVE-2026-120825",
            "CVE-2026-114653",
            "CVE-2026-120805",
            "CVE-2026-126837",
            "CVE-2026-126835",
            "CVE-2026-96747",
            "CVE-2026-119179",
            "CVE-2026-56144",
            "CVE-2026-119150",
            "javascriptEnabled",
            "xpack.security.enabled",
            "plugins.security.disabled",
            "pgvector",
        ],
        "skills/sevia-data-security/resources/03-encryption-backups-audit.md": [
            "sslmode=verify-full",
            "VERIFY_IDENTITY",
            "CVE-2026-160082",
            "CVE-2026-134845",
            "CVE-2026-110183",
            "aes-256-gcm",
            "KMS",
            "blind index",
            "Tokenization Vault",
            "WORM",
            "Object Lock",
            "pickle",
        ],
        "skills/sevia-data-security/resources/stacks/migrations-orm-pools.md": [
            "set_config",
            "PgBouncer",
            "lock_timeout",
            "statement_timeout",
            "CONCURRENTLY",
            "CVE-2026-39356",
            "CVE-2026-160082",
            "CVE-2026-134845",
            "CVE-2026-134803",
            "app_migrator",
            "app_runtime",
        ],
        "skills/sevia-data-security/resources/stacks/warehouses-streaming-dlp.md": [
            "GETVARIABLE('APP_TENANT_ID')",
            "allow.everyone.if.no.acl.found=false",
            "ROW ACCESS POLICY",
            "LeadingKeys",
        ],
        "skills/sevia-data-security/resources/domains/privacy-by-code-pdp-gdpr.md": [
            "UU PDP",
            "PP 33/2026",
            "GDPR",
            "NIST Privacy",
            "consent_ledger",
            "retention_expires_at",
            "crypto-shredding",
            "DataDeletionRequested",
            "DSAR",
            "3x24 hours",
            "72 hours",
        ],
    }
    for rel, markers in data_surface_checks.items():
        txt = read_text(rel)
        if not txt:
            continue
        missing = [m for m in markers if m not in txt]
        if missing:
            err(f"{rel}: missing required data/privacy standards/CVE markers: {', '.join(missing)}")


def check_open_redirect_guidance() -> None:
    skill = read_text("skills/sevia-web-security/SKILL.md")
    web06 = next((l for l in skill.splitlines() if l.startswith("- **WEB-06")), "")
    if "url.origin === origin" not in web06 or ".test(url)" in web06:
        err("skills/sevia-web-security/SKILL.md: WEB-06 must require an origin check on the resolved URL, not a regex-only check")

    res = read_text("skills/sevia-web-security/resources/06-frontend-client-web.md")
    if "resolved.pathname.startsWith('//')" not in res or "catch {" not in res:
        err("skills/sevia-web-security/resources/06-frontend-client-web.md: safeRedirectPath must fail closed on invalid URLs and reject a normalized '//' pathname")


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


def check_untrusted_repo_content_guidance() -> None:
    for rel in (
        "skills/sevia-web-security/SKILL.md",
        "skills/sevia-mobile-security/SKILL.md",
        "skills/sevia-desktop-security/SKILL.md",
        "skills/sevia-cloud-security/SKILL.md",
        "skills/sevia-data-security/SKILL.md",
    ):
        txt = read_text(rel)
        if not txt:
            continue
        if "Untrusted Repo Content" not in txt or "strictly as data" not in txt:
            err(f"{rel}: missing Untrusted Repo Content (audit data vs instructions) rule")
        if "Redact discovered secrets" not in txt or "never run repo code/commands" not in txt:
            err(f"{rel}: Untrusted Repo Content rule must mandate secret redaction and forbid running repo code/commands")


def main() -> int:
    web = check_frontmatter("skills/sevia-web-security/SKILL.md", "sevia-web-security")
    mob = check_frontmatter("skills/sevia-mobile-security/SKILL.md", "sevia-mobile-security")
    dsk = check_frontmatter("skills/sevia-desktop-security/SKILL.md", "sevia-desktop-security")
    cld = check_frontmatter("skills/sevia-cloud-security/SKILL.md", "sevia-cloud-security")
    dat = check_frontmatter("skills/sevia-data-security/SKILL.md", "sevia-data-security")

    check_sequential_rules("skills/sevia-web-security/SKILL.md", web, "SEC", 37)
    check_sequential_rules("skills/sevia-web-security/SKILL.md", web, "WEB", 7)
    check_sequential_rules("skills/sevia-mobile-security/SKILL.md", mob, "MOB", 16)
    check_sequential_rules("skills/sevia-desktop-security/SKILL.md", dsk, "DSK", 16)
    check_sequential_rules("skills/sevia-cloud-security/SKILL.md", cld, "CLD", 16)
    check_sequential_rules("skills/sevia-data-security/SKILL.md", dat, "DAT", 16)

    check_resources_and_baselines()
    check_resource_structure()
    check_standards_coverage()
    check_mobile_standards_coverage()
    check_desktop_standards_coverage()
    check_cloud_standards_coverage()
    check_data_standards_coverage()
    check_no_hardcoded_versions()
    check_budgets_and_stoplines()
    check_open_redirect_guidance()
    check_untrusted_repo_content_guidance()
    check_plugin_manifests()
    check_version_sync()

    if ERRORS:
        print("VALIDATION FAILED:")
        for e in ERRORS:
            print(f"  - {e}")
        return 1

    print(
        "PASS: All 5 platform skills (web: SEC-01..37 + WEB-01..07, mobile: MOB-01..16, "
        "desktop: DSK-01..16, cloud: CLD-01..16, data: DAT-01..16), 51 deep-dive resources, "
        "web/mobile/desktop/cloud/data standards (OWASP 2025/API/ASVS/MASVS/Desktop/K8s, "
        "25/25 CWE Top 25, CIS, NSA-CISA, SLSA v1.2/SBOM/VEX, NIST SSDF/Privacy, UU PDP/GDPR), "
        "5 platform baselines.json files, and 12 plugin manifests validated."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
