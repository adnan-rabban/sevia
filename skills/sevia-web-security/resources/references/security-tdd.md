# Security TDD: Negative Security Regression Tests

> Focused practice guide for [`sevia-web-security/SKILL.md`](../../SKILL.md) (`during` mode edits and post-fix verification). Load this lightweight guide instead of the full supply-chain playbook (`../05-supply-chain-cve-tdd-owasp2025.md`) when adding negative security regression tests for code changes.

**Activation Condition:** Load alongside the single surface or stack module matching the code being edited whenever shipping a security-sensitive feature or remediating a vulnerability.

## Patterns

### Shipping Fixes Without Negative Security Tests: Security TDD (Workflow Practice)

- **Tell:** Writing only "happy path" tests (`200 OK` for valid owner access) without testing cross-user BOLA access, mass-assignment tampering, SSRF IPv4-mapped IPv6/rebinding, or parallel race conditions.
- **Why:** Without automated exploit regression tests, future refactors silently reopen critical security flaws.
- **Fix:** Follow the **Red-Green-Refactor Security TDD Cycle** for every sensitive endpoint or security fix:
  1. **RED:** Write a negative test proving the exploit works before the fix and assert `403`/`404` or `1 success, 4 rejected`:
     ```ts
     // BOLA cross-tenant probe (SEC-03) & parallel TOCTOU probe (SEC-24)
     const bolaRes = await fetchAs(userB, `/api/orders/${userAOrderId}`);
     expect([403, 404]).toContain(bolaRes.status);

     const race = await Promise.all(
       Array.from({ length: 5 }, () => spendCredits(userA, 100)) // balance = 100
     );
     expect(race.filter((r) => r.status === 200)).toHaveLength(1);
     ```
     ```python
     # SSRF IPv4-mapped IPv6 & DNS rebinding negative test (SEC-08)
     def test_ssrf_blocks_rebinding_and_mapped_loopback(monkeypatch):
         calls = iter([
             [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", 443, 0, 0))],
         ])
         monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: next(calls))
         with pytest.raises(ValueError, match="blocked non-public"):
             resolve_public_ips("rebind.attacker.test", 443)
     ```
  2. **GREEN:** Implement the DAL ownership predicate, DTO allowlist, or atomic SQL update until the negative test passes.
  3. **REFACTOR:** Extract the guard into shared DAL/middleware helpers.

## Security TDD Checklist

- [ ] Every security fix or sensitive endpoint includes an automated negative regression test proving the abuse case fails (`403`/`404`, `400`, or bounded atomic concurrency) alongside legitimate-path tests (`SEC-03`, `SEC-04`, `SEC-08`, `SEC-24`).
- [ ] Negative tests cover bypass encodings and sibling inputs relevant to the surface (e.g., cross-tenant IDs, `::ffff:127.0.0.1` / DNS rebinding, parallel bursts, or unexpected field tampering).
- [ ] Shared authorization, validation, and concurrency guards remain covered by the test suite after refactoring.
