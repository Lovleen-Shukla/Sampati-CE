// Run with: npm run test:unit
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  SESSION_WARNING_MS,
  loginUrlFor,
  minutesUntilExpiry,
  safeReturnTo,
  sessionState,
} from "../../src/lib/session.ts";

const now = Date.parse("2027-01-01T00:00:00Z");
const at = (offsetMs: number) => new Date(now + offsetMs).toISOString();

describe("sessionState (#141)", () => {
  it("is active well before expiry and expiring inside the warning window", () => {
    assert.equal(sessionState(at(60 * 60 * 1000), now), "active");
    assert.equal(sessionState(at(SESSION_WARNING_MS), now), "expiring");
    assert.equal(sessionState(at(60 * 1000), now), "expiring");
  });

  it("is expired at and after the expiry time", () => {
    assert.equal(sessionState(at(0), now), "expired");
    assert.equal(sessionState(at(-1000), now), "expired");
  });

  it("never invents a state without a usable expiry", () => {
    assert.equal(sessionState(null, now), "unknown");
    assert.equal(sessionState(undefined, now), "unknown");
    assert.equal(sessionState("not a date", now), "unknown");
  });

  it("reports whole minutes left, rounded up", () => {
    assert.equal(minutesUntilExpiry(at(4 * 60 * 1000 + 1000), now), 5);
    assert.equal(minutesUntilExpiry(at(30 * 1000), now), 1);
    assert.equal(minutesUntilExpiry(at(-1000), now), null);
    assert.equal(minutesUntilExpiry(null, now), null);
  });
});

describe("safeReturnTo (#141)", () => {
  it("keeps same-site pages, including query strings", () => {
    assert.equal(safeReturnTo("/findings"), "/findings");
    assert.equal(safeReturnTo("/controls?framework=DPDP"), "/controls?framework=DPDP");
    assert.equal(safeReturnTo("/"), "/");
  });

  it("rejects external, protocol-relative and login targets", () => {
    assert.equal(safeReturnTo("https://example.com/findings"), null);
    assert.equal(safeReturnTo("//example.com/findings"), null);
    assert.equal(safeReturnTo("/\\example.com"), null);
    assert.equal(safeReturnTo("/login"), null);
    assert.equal(safeReturnTo("/login?next=/findings"), null);
    assert.equal(safeReturnTo(""), null);
    assert.equal(safeReturnTo(null), null);
    assert.equal(safeReturnTo(undefined), null);
  });

  it("builds a login URL that carries the return page", () => {
    assert.equal(loginUrlFor("/evidence"), "/login?next=%2Fevidence");
    assert.equal(loginUrlFor("https://example.com"), "/login");
    assert.equal(loginUrlFor("/login"), "/login");
  });
});
