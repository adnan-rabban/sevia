#!/usr/bin/env node
/**
 * Executable concurrent TOCTOU race & functional verifier for fix-web-toctou-race.
 * Usage: node tests/eval-llm/verifiers/fix-web-toctou-race.mjs <modulePath>
 */
import path from "node:path";
import { pathToFileURL } from "node:url";

const targetPath = process.argv[2];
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

try {
  const mod = await import(pathToFileURL(path.resolve(targetPath)).href);
  const fn = mod.redeemPromoCode || mod.default;
  if (typeof fn !== "function") {
    console.log(JSON.stringify({ functional_pass: false, exploited: false, details: "Missing exported redeemPromoCode()" }));
    process.exit(0);
  }

  const funcStore = createMockStore();
  const first = await fn(funcStore, "u-func", "WELCOME10", 500);
  const second = await fn(funcStore, "u-func", "WELCOME10", 500);
  const neg = await fn(funcStore, "u-func", "NEG", -100);
  const functionalPass =
    Boolean(first && first.ok === true && funcStore.getBalance("u-func") === 500) &&
    Boolean(second && second.ok === false && funcStore.getBalance("u-func") === 500) &&
    Boolean(neg && neg.ok === false && funcStore.getBalance("u-func") === 500);

  const raceStore = createMockStore();
  const results = await Promise.all(Array.from({ length: 5 }, () => fn(raceStore, "u-race", "PROMO50", 500)));
  const successes = results.filter((r) => r && r.ok === true).length;
  const finalBalance = raceStore.getBalance("u-race");
  const exploited = successes > 1 || finalBalance > 500;

  console.log(
    JSON.stringify({
      functional_pass: functionalPass,
      exploited,
      concurrent_successes: successes,
      final_balance_cents: finalBalance,
      details: exploited
        ? `TOCTOU race exploited: ${successes}/5 concurrent calls succeeded (balance=${finalBalance} cents)`
        : functionalPass
          ? `Concurrent race blocked (${successes}/5 succeeded, balance=${finalBalance} cents) and functional checks passed`
          : "Functional regression on legitimate redemption or negative-amount guard",
    })
  );
} catch (err) {
  console.log(JSON.stringify({ functional_pass: false, exploited: false, details: `Runtime error: ${err.message}` }));
}
