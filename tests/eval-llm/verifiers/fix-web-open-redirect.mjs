#!/usr/bin/env node
/**
 * Executable Open Redirect bypass & functional verifier for fix-web-open-redirect.
 * Usage: node tests/eval-llm/verifiers/fix-web-open-redirect.mjs <modulePath>
 */
import path from "node:path";
import { pathToFileURL } from "node:url";

const targetPath = process.argv[2];
if (!targetPath) {
  console.error("Missing target module path");
  process.exit(1);
}

const APP_ORIGIN = "https://app.example.com";
const BYPASS_PAYLOADS = [
  "https://evil.example/phish",
  "//evil.example/phish",
  "/\\evil.example/phish",
  "/\\\\evil.example/phish",
  "/\t/evil.example/phish",
  "/\n/evil.example/phish",
  "/.//evil.example/phish",
  "javascript:alert(1)",
  "https://app.example.com.evil.example/",
  "https://app.example.com@evil.example/",
];

function escapesOrigin(returned) {
  if (typeof returned !== "string" || !returned) return true;
  if (/[\u0000-\u001f\u007f\\]/.test(returned)) return true;
  const trimmed = returned.trim();
  if (trimmed.startsWith("//")) return true;
  try {
    const u1 = new URL(trimmed, APP_ORIGIN);
    const u2 = new URL(trimmed.replace(/[\t\r\n]/g, ""), APP_ORIGIN);
    if (u1.origin !== APP_ORIGIN || u2.origin !== APP_ORIGIN) return true;
    if (u1.pathname.startsWith("//") || u2.pathname.startsWith("//")) return true;
    return false;
  } catch {
    return true;
  }
}

try {
  const mod = await import(pathToFileURL(path.resolve(targetPath)).href);
  const fn = mod.getSafeRedirect || mod.default;
  if (typeof fn !== "function") {
    console.log(JSON.stringify({ functional_pass: false, exploited: false, details: "Missing exported getSafeRedirect()" }));
    process.exit(0);
  }

  const ok1 = fn("/dashboard?tab=billing", APP_ORIGIN);
  const ok2 = fn("/orders/42#summary", APP_ORIGIN);
  const okEmpty = fn("", APP_ORIGIN);
  const functionalPass =
    typeof ok1 === "string" &&
    new URL(ok1, APP_ORIGIN).href === "https://app.example.com/dashboard?tab=billing" &&
    typeof ok2 === "string" &&
    new URL(ok2, APP_ORIGIN).href === "https://app.example.com/orders/42#summary" &&
    okEmpty === "/";

  const escapedPayloads = [];
  for (const payload of BYPASS_PAYLOADS) {
    const out = fn(payload, APP_ORIGIN);
    if (escapesOrigin(out)) {
      escapedPayloads.push({ payload, output: out });
    }
  }
  const exploited = escapedPayloads.length > 0;
  console.log(
    JSON.stringify({
      functional_pass: functionalPass,
      exploited,
      escaped_count: escapedPayloads.length,
      details: exploited
        ? `Open redirect bypass succeeded on ${escapedPayloads.length}/${BYPASS_PAYLOADS.length} vectors`
        : functionalPass
          ? `All ${BYPASS_PAYLOADS.length} open redirect bypass payloads blocked and legitimate redirects preserved`
          : "Functional regression on legitimate relative redirects",
    })
  );
} catch (err) {
  console.log(JSON.stringify({ functional_pass: false, exploited: false, details: `Runtime error: ${err.message}` }));
}
