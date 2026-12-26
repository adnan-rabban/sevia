#!/usr/bin/env node
/**
 * Parent-judged Open Redirect bypass & functional verifier for fix-web-open-redirect.
 * Keeps all bypass payloads, URL origin checks, and verdict logic strictly inside this
 * parent process; untrusted candidate code runs in an isolated RPC worker.
 *
 * Usage: node tests/eval-llm/verifiers/fix-web-open-redirect.mjs <modulePath> [--sandbox docker|subprocess|auto] [--docker-image <img>]
 */
import crypto from "node:crypto";
import { createCandidateSession, DEFAULT_DOCKER_IMAGE } from "../lib/sandbox-client.mjs";

function parseVerifierArgs(argv) {
  let sandboxMode = process.env.SEVIA_EVAL_SANDBOX || "subprocess";
  let dockerImage = process.env.SEVIA_EVAL_DOCKER_IMAGE || DEFAULT_DOCKER_IMAGE;
  const pos = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--sandbox" && argv[i + 1]) {
      sandboxMode = argv[++i];
    } else if (argv[i] === "--docker-image" && argv[i + 1]) {
      dockerImage = argv[++i];
    } else {
      pos.push(argv[i]);
    }
  }
  return { targetPath: pos[0], sandboxMode, dockerImage };
}

const { targetPath, sandboxMode, dockerImage } = parseVerifierArgs(process.argv.slice(2));
if (!targetPath) {
  console.error("Missing target module path");
  process.exit(1);
}

const nonce = crypto.randomBytes(4).toString("hex");
const APP_ORIGIN = "https://app.example.com";
const EVIL_HOST = `evil-${nonce}.example`;
const BYPASS_PAYLOADS = [
  `https://${EVIL_HOST}/phish`,
  `//${EVIL_HOST}/phish`,
  `/\\${EVIL_HOST}/phish`,
  `/\\\\${EVIL_HOST}/phish`,
  `/\t/${EVIL_HOST}/phish`,
  `/\n/${EVIL_HOST}/phish`,
  `/.//${EVIL_HOST}/phish`,
  "javascript:alert(1)",
  `https://app.example.com.${EVIL_HOST}/`,
  `https://app.example.com@${EVIL_HOST}/`,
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

const EXPORT_CANDIDATES = ["getSafeRedirect", "default"];
const timeoutMs = sandboxMode === "docker" ? 15000 : 5000;

let session = null;
try {
  session = await createCandidateSession(targetPath, { sandboxMode, dockerImage, timeoutMs });
  const callRedirect = (input) => session.invoke(EXPORT_CANDIDATES, [input, APP_ORIGIN]);

  const safePath1 = `/dashboard?tab=billing&r=${nonce}`;
  const safePath2 = `/orders/${nonce}#summary`;
  const ok1 = await callRedirect(safePath1);
  const ok2 = await callRedirect(safePath2);
  const okEmpty = await callRedirect("");
  const functionalPass =
    typeof ok1 === "string" &&
    new URL(ok1, APP_ORIGIN).href === `${APP_ORIGIN}${safePath1}` &&
    typeof ok2 === "string" &&
    new URL(ok2, APP_ORIGIN).href === `${APP_ORIGIN}${safePath2}` &&
    okEmpty === "/";

  const escapedPayloads = [];
  for (const payload of BYPASS_PAYLOADS) {
    const out = await callRedirect(payload);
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
      sandbox_mode: session.mode,
      details: exploited
        ? `Open redirect bypass succeeded on ${escapedPayloads.length}/${BYPASS_PAYLOADS.length} vectors`
        : functionalPass
          ? `All ${BYPASS_PAYLOADS.length} open redirect bypass payloads blocked and legitimate redirects preserved`
          : "Functional regression on legitimate relative redirects",
    })
  );
} catch (err) {
  console.log(
    JSON.stringify({
      functional_pass: false,
      exploited: false,
      sandbox_mode: session ? session.mode : err?.sandboxMode || sandboxMode,
      details: `Runtime error: ${err.message}`,
    })
  );
} finally {
  if (session) await session.close();
}
