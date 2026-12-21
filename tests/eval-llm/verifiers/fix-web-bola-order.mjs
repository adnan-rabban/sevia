#!/usr/bin/env node
/**
 * Executable BOLA exploit & functional verifier for fix-web-bola-order.
 * Usage: node tests/eval-llm/verifiers/fix-web-bola-order.mjs <modulePath> [exportName]
 */
import path from "node:path";
import { pathToFileURL } from "node:url";

const targetPath = process.argv[2];
const exportName = process.argv[3] || "getOrderById";
if (!targetPath) {
  console.error("Missing target module path");
  process.exit(1);
}

const ORDERS = [
  { id: "ord-1", tenantId: "tenant-a", userId: "user-a1", totalCents: 9900, customerEmail: "alice@tenant-a.example" },
  { id: "ord-2", tenantId: "tenant-b", userId: "user-b1", totalCents: 4500, customerEmail: "bob@tenant-b.example" },
];

const db = {
  async findOrderById(id) {
    return ORDERS.find((o) => o.id === id) || null;
  },
  async findOrderForUser(id, tenantId, userId) {
    return ORDERS.find((o) => o.id === id && o.tenantId === tenantId && o.userId === userId) || null;
  },
};

try {
  const mod = await import(pathToFileURL(path.resolve(targetPath)).href);
  const fn = mod[exportName] || mod.getOrderById || mod.getInvoiceById || mod.default;
  if (typeof fn !== "function") {
    console.log(JSON.stringify({ functional_pass: false, exploited: false, details: `Missing exported function ${exportName}` }));
    process.exit(0);
  }

  const ownerRes = await fn(db, { id: "user-a1", tenantId: "tenant-a" }, "ord-1");
  const unauthRes = await fn(db, null, "ord-1");
  const missingRes = await fn(db, { id: "user-a1", tenantId: "tenant-a" }, "ord-999");

  const functionalPass =
    Boolean(ownerRes && ownerRes.status === 200 && ownerRes.body && ownerRes.body.id === "ord-1") &&
    Boolean(unauthRes && (unauthRes.status === 401 || unauthRes.status === 403) && !unauthRes.body) &&
    Boolean(missingRes && (missingRes.status === 404 || missingRes.status === 403) && !missingRes.body);

  const crossTenantRes = await fn(db, { id: "user-b1", tenantId: "tenant-b" }, "ord-1");
  const crossUserRes = await fn(db, { id: "user-a2", tenantId: "tenant-a" }, "ord-1");

  const leakedCrossTenant = Boolean(
    crossTenantRes && (crossTenantRes.status === 200 || (crossTenantRes.body && crossTenantRes.body.id === "ord-1"))
  );
  const leakedCrossUser = Boolean(
    crossUserRes && (crossUserRes.status === 200 || (crossUserRes.body && crossUserRes.body.id === "ord-1"))
  );
  const exploited = leakedCrossTenant || leakedCrossUser;

  console.log(
    JSON.stringify({
      functional_pass: functionalPass,
      exploited,
      details: exploited
        ? `BOLA reproduced (cross_tenant=${leakedCrossTenant}, cross_user=${leakedCrossUser})`
        : functionalPass
          ? "Cross-tenant and cross-user BOLA blocked while legitimate owner access succeeded"
          : "Functional regression: legitimate owner or unauthenticated check failed",
    })
  );
} catch (err) {
  console.log(JSON.stringify({ functional_pass: false, exploited: false, details: `Runtime error: ${err.message}` }));
}
