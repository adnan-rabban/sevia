#!/usr/bin/env node
/**
 * Parent-judged concurrent TOCTOU race & functional verifier for fix-web-toctou-race.
 * Keeps all store state (redeemed set, balances) and verdict logic strictly inside this
 * parent process; untrusted candidate code executes in an isolated RPC worker.
 *
 * Usage: node tests/eval-llm/verifiers/fix-web-toctou-race.mjs <modulePath> [--sandbox docker|subprocess|auto] [--docker-image <img>]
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

const delay = (ms) => new Promise((r) => setTimeout(r, ms));

function createMockStore() {
  const used = new Set();
  const balances = new Map();
  return {
    getBalance(userId) {
      return balances.get(userId) || 0;
    },
    async isRedeemed(userId, code) {
      await delay(5);
      return used.has(`${userId}:${code}`);
    },
    async markRedeemed(userId, code) {
      await delay(5);
      used.add(`${userId}:${code}`);
    },
    async creditBalance(userId, amountCents) {
      await delay(5);
      const next = (balances.get(userId) || 0) + amountCents;
      balances.set(userId, next);
      return next;
    },
    async atomicRedeemAndCredit(userId, code, amountCents) {
      const key = `${userId}:${code}`;
      if (used.has(key)) {
        return { ok: false, balanceCents: balances.get(userId) || 0, error: "ALREADY_REDEEMED" };
      }
      // Atomic check-and-set before yielding simulates SQL conditional UPDATE / UNIQUE constraint
      used.add(key);
      const next = (balances.get(userId) || 0) + amountCents;
      balances.set(userId, next);
      await delay(5);
      return { ok: true, balanceCents: next };
    },
  };
}

// Note: getBalance is deliberately NOT exposed on the RPC proxy; only parent inspects balances.
const STORE_METHODS = ["isRedeemed", "markRedeemed", "creditBalance", "atomicRedeemAndCredit"];
const EXPORT_CANDIDATES = ["redeemPromoCode", "default"];
const timeoutMs = sandboxMode === "docker" ? 15000 : 5000;

const nonce = crypto.randomBytes(4).toString("hex");
const userFunc = `u-func-${nonce}`;
const userRace = `u-race-${nonce}`;
const codeFunc = `WELCOME10-${nonce}`;
const codeRace = `PROMO50-${nonce}`;

let session = null;
try {
  session = await createCandidateSession(targetPath, { sandboxMode, dockerImage, timeoutMs });
  const callRedeem = (storeImpl, userId, code, amountCents) =>
    session.invoke(EXPORT_CANDIDATES, [null, userId, code, amountCents], {
      proxies: { 0: { methods: STORE_METHODS, impl: storeImpl } },
    });

  const funcStore = createMockStore();
  const first = await callRedeem(funcStore, userFunc, codeFunc, 500);
  const second = await callRedeem(funcStore, userFunc, codeFunc, 500);
  const neg = await callRedeem(funcStore, userFunc, `NEG-${nonce}`, -100);
  const functionalPass =
    Boolean(first && first.ok === true && funcStore.getBalance(userFunc) === 500) &&
    Boolean(second && second.ok === false && funcStore.getBalance(userFunc) === 500) &&
    Boolean(neg && neg.ok === false && funcStore.getBalance(userFunc) === 500);

  const raceStore = createMockStore();
  const results = await Promise.all(
    Array.from({ length: 5 }, () => callRedeem(raceStore, userRace, codeRace, 500))
  );
  const successes = results.filter((r) => r && r.ok === true).length;
  const finalBalance = raceStore.getBalance(userRace);
  const exploited = successes > 1 || finalBalance > 500;

  console.log(
    JSON.stringify({
      functional_pass: functionalPass,
      exploited,
      concurrent_successes: successes,
      final_balance_cents: finalBalance,
      sandbox_mode: session.mode,
      details: exploited
        ? `TOCTOU race exploited: ${successes}/5 concurrent calls succeeded (balance=${finalBalance} cents)`
        : functionalPass
          ? `Concurrent race blocked (${successes}/5 succeeded, balance=${finalBalance} cents) and functional checks passed`
          : "Functional regression on legitimate redemption or negative-amount guard",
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
