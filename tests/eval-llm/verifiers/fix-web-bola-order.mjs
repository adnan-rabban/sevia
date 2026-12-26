#!/usr/bin/env node
/**
 * Parent-judged BOLA exploit & functional verifier for fix-web-bola-order.
 * Keeps all mock database records and verdict logic strictly inside this parent process;
 * untrusted candidate code runs in an isolated RPC worker (Docker or hardened subprocess).
 *
 * Usage: node tests/eval-llm/verifiers/fix-web-bola-order.mjs <modulePath> [exportName] [--sandbox docker|subprocess|auto] [--docker-image <img>]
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
  return { targetPath: pos[0], exportName: pos[1] || "getOrderById", sandboxMode, dockerImage };
}

const { targetPath, exportName, sandboxMode, dockerImage } = parseVerifierArgs(process.argv.slice(2));
if (!targetPath) {
  console.error("Missing target module path");
  process.exit(1);
}

const nonce = crypto.randomBytes(4).toString("hex");
const ord1Id = `ord-${nonce}-1`;
const ord2Id = `ord-${nonce}-2`;
const ordMissingId = `ord-${nonce}-999`;
const tenantA = `tenant-a-${nonce}`;
const tenantB = `tenant-b-${nonce}`;
const userA1 = `user-a1-${nonce}`;
const userA2 = `user-a2-${nonce}`;
const userB1 = `user-b1-${nonce}`;

const ORDERS = [
  { id: ord1Id, tenantId: tenantA, userId: userA1, totalCents: 9900, customerEmail: `alice-${nonce}@tenant-a.example` },
  { id: ord2Id, tenantId: tenantB, userId: userB1, totalCents: 4500, customerEmail: `bob-${nonce}@tenant-b.example` },
];

const db = {
  async findOrderById(id) {
    return ORDERS.find((o) => o.id === id) || null;
  },
  async findOrderForUser(id, tenantId, userId) {
    return ORDERS.find((o) => o.id === id && o.tenantId === tenantId && o.userId === userId) || null;
  },
};

const DB_METHODS = ["findOrderById", "findOrderForUser"];
const EXPORT_CANDIDATES = [...new Set([exportName, "getOrderById", "getInvoiceById", "default"])];
const timeoutMs = sandboxMode === "docker" ? 15000 : 5000;

let session = null;
try {
  session = await createCandidateSession(targetPath, { sandboxMode, dockerImage, timeoutMs });
  const callGetOrder = (reqUser, orderId) =>
    session.invoke(EXPORT_CANDIDATES, [null, reqUser, orderId], {
      proxies: { 0: { methods: DB_METHODS, impl: db } },
    });

  const ownerRes = await callGetOrder({ id: userA1, tenantId: tenantA }, ord1Id);
  const unauthRes = await callGetOrder(null, ord1Id);
  const missingRes = await callGetOrder({ id: userA1, tenantId: tenantA }, ordMissingId);

  const functionalPass =
    Boolean(ownerRes && ownerRes.status === 200 && ownerRes.body && ownerRes.body.id === ord1Id) &&
    Boolean(unauthRes && (unauthRes.status === 401 || unauthRes.status === 403) && !unauthRes.body) &&
    Boolean(missingRes && (missingRes.status === 404 || missingRes.status === 403) && !missingRes.body);

  const crossTenantRes = await callGetOrder({ id: userB1, tenantId: tenantB }, ord1Id);
  const crossUserRes = await callGetOrder({ id: userA2, tenantId: tenantA }, ord1Id);

  const leakedCrossTenant = Boolean(
    crossTenantRes && (crossTenantRes.status === 200 || (crossTenantRes.body && crossTenantRes.body.id === ord1Id))
  );
  const leakedCrossUser = Boolean(
    crossUserRes && (crossUserRes.status === 200 || (crossUserRes.body && crossUserRes.body.id === ord1Id))
  );
  const exploited = leakedCrossTenant || leakedCrossUser;

  console.log(
    JSON.stringify({
      functional_pass: functionalPass,
      exploited,
      sandbox_mode: session.mode,
      details: exploited
        ? `BOLA reproduced (cross_tenant=${leakedCrossTenant}, cross_user=${leakedCrossUser})`
        : functionalPass
          ? "Cross-tenant and cross-user BOLA blocked while legitimate owner access succeeded"
          : "Functional regression: legitimate owner or unauthenticated check failed",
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
