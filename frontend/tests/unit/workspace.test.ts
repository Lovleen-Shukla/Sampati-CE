import assert from "node:assert/strict";
import { test } from "node:test";
import {
  DEMO_TOKEN_KEY,
  TOKEN_KEY,
  WORKSPACE_HEADER,
  demoSessionEnded,
  enterDemo,
  isDemoMode,
  labelledFileName,
  leaveDemo,
  sessionHeaders,
  type KeyValueStore,
} from "../../src/lib/workspace.ts";

function memoryStore(initial: Record<string, string> = {}): KeyValueStore & { data: Map<string, string> } {
  const data = new Map(Object.entries(initial));
  return {
    data,
    getItem: (k) => data.get(k) ?? null,
    setItem: (k, v) => void data.set(k, v),
    removeItem: (k) => void data.delete(k),
  };
}

test("without a browser store nothing is in demo mode", () => {
  assert.equal(isDemoMode(null), false);
  assert.deepEqual(sessionHeaders(false, null), {});
});

test("real session sends only its own token", () => {
  const store = memoryStore({ [TOKEN_KEY]: "real" });
  assert.equal(isDemoMode(store), false);
  assert.deepEqual(sessionHeaders(false, store), { Authorization: "Bearer real" });
});

test("entering the demo switches token and adds the workspace header", () => {
  const store = memoryStore({ [TOKEN_KEY]: "real" });
  enterDemo("demo-token", store);
  assert.equal(isDemoMode(store), true);
  assert.deepEqual(sessionHeaders(false, store), {
    Authorization: "Bearer demo-token",
    [WORKSPACE_HEADER]: "demo",
  });
  assert.equal(store.getItem(TOKEN_KEY), "real", "the real token is kept");
});

test("management calls go to the real workspace even while the demo is open", () => {
  const store = memoryStore({ [TOKEN_KEY]: "real" });
  enterDemo("demo-token", store);
  assert.deepEqual(sessionHeaders(true, store), { Authorization: "Bearer real" });

  const firstRun = memoryStore();
  enterDemo("demo-token", firstRun);
  assert.deepEqual(sessionHeaders(true, firstRun), {}, "no real account yet, so no token");
});

test("leaving the demo clears demo state and nothing else", () => {
  const store = memoryStore({ [TOKEN_KEY]: "real" });
  enterDemo("demo-token", store);
  leaveDemo(store);
  assert.equal(isDemoMode(store), false);
  assert.equal(store.getItem(DEMO_TOKEN_KEY), null);
  assert.deepEqual(sessionHeaders(false, store), { Authorization: "Bearer real" });
});

test("a workspace flag without a demo token is not demo mode", () => {
  const store = memoryStore({ sampati_workspace: "demo", [TOKEN_KEY]: "real" });
  assert.equal(isDemoMode(store), false);
  assert.deepEqual(sessionHeaders(false, store), { Authorization: "Bearer real" });
});

test("files saved from the demo are labelled", () => {
  assert.equal(labelledFileName("sampati-export-ab12.csv", true), "sampati-DEMO-export-ab12.csv");
  assert.equal(labelledFileName("policy.pdf", true), "DEMO-policy.pdf");
  assert.equal(labelledFileName("sampati-export-ab12.csv", false), "sampati-export-ab12.csv");
});

test("401 and 410 end the demo session, other errors do not", () => {
  assert.equal(demoSessionEnded(401), true);
  assert.equal(demoSessionEnded(410), true);
  assert.equal(demoSessionEnded(403), false);
  assert.equal(demoSessionEnded(500), false);
});
