import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";
import ts from "typescript";
import { translateWith } from "../../src/i18n/locale.ts";

const catalogue = JSON.parse(readFileSync(new URL("../../src/i18n/en.json", import.meta.url), "utf8"));
const translate = (path: string) => translateWith({ en: catalogue }, "en", path);
const sources = new Map(
  ["app/login/page.tsx", "app/settings/page.tsx", "components/IntegrationSettings.tsx"].map((file) => {
    const source = readFileSync(new URL(`../../src/${file}`, import.meta.url), "utf8");
    return [file, ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)];
  }),
);

// Exercise the actual component expressions without adding a React test runtime
// or moving presentation logic into the translation infrastructure.
function renderMessage(file: string, key: string, variables: Record<string, unknown>): string {
  const source = sources.get(file)!;
  const matches: ts.CallExpression[] = [];
  function visit(node: ts.Node) {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const receiver = node.expression.expression;
      if (
        node.expression.name.text === "replace" &&
        ts.isCallExpression(receiver) &&
        receiver.expression.getText(source) === "t" &&
        ts.isStringLiteral(receiver.arguments[0]) &&
        receiver.arguments[0].text === key
      ) {
        matches.push(node);
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
  assert.equal(matches.length, 1, `expected one production expression for ${key}`);
  const script = ts.transpileModule(`(${matches[0].getText(source)})`, {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText;
  return runInNewContext(script, { t: translate, ...variables });
}

test("account and settings translation references resolve to non-empty English messages", () => {
  for (const source of sources.values()) {
    function visit(node: ts.Node) {
      if (
        ts.isCallExpression(node) &&
        node.expression.getText(source) === "t" &&
        ts.isStringLiteral(node.arguments[0])
      ) {
        assert.notEqual(translate(node.arguments[0].text), "", node.arguments[0].text);
      }
      ts.forEachChild(node, visit);
    }
    visit(source);
  }
});

const emails = [
  "admin@company.in",
  "$&$1$`$'@example.test",
  "{email}{date}@example.test",
  "<admin>&name@example.test",
];

test("password-reset notices preserve email text and final punctuation", () => {
  for (const email of emails) {
    assert.equal(
      renderMessage("app/settings/page.tsx", "settings.passwordResetNotice", { resetTarget: { email } }),
      `Reset password for ${email}.`,
    );
  }
});

test("password-reset labels preserve email text for assistive technology", () => {
  for (const email of emails) {
    assert.equal(
      renderMessage("app/settings/page.tsx", "settings.resetPasswordLabel", { resetTarget: { email } }),
      `New password for ${email}`,
    );
  }
});

const dates = ["2026-12-31T10:00:00Z", "$&$1$`$' {date} {email}"];

test("API-key revocation messages insert dates literally", () => {
  for (const date of dates) {
    assert.equal(
      renderMessage("components/IntegrationSettings.tsx", "settings.apiKeyRevokedAt", { key: { revoked_at: date } }),
      `Revoked ${date}`,
    );
  }
});

test("API-key expiry messages insert dates literally", () => {
  for (const date of dates) {
    assert.equal(
      renderMessage("components/IntegrationSettings.tsx", "settings.apiKeyExpiry", { key: { expires_at: date } }),
      `Expires ${date}`,
    );
  }
});
