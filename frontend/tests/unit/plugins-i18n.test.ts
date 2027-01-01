import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";
import React, { type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";
import { translateWith } from "../../src/i18n/locale.ts";
import * as badges from "../../src/lib/marketplace-badges.ts";
import * as marketplace from "../../src/lib/marketplace.ts";

const catalogueText = readFileSync(new URL("../../src/i18n/en.json", import.meta.url), "utf8");
const catalogue = JSON.parse(catalogueText);
const translate = (key: string) => translateWith({ en: catalogue }, "en", key);
const files = ["app/plugins/page.tsx", "app/plugins/install-sections.tsx", "app/plugins/marketplace-section.tsx", "app/plugins/jobs-section.tsx", "app/plugins/badge-class.ts", "components/SchemaConfigForm.tsx", "lib/marketplace-badges.ts"];
const sources = new Map(files.map((file) => {
  const text = readFileSync(new URL(`../../src/${file}`, import.meta.url), "utf8");
  return [file, ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, file.endsWith("tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS)];
}));

function message(key: string, variables: Record<string, unknown>): string {
  const source = sources.get("app/plugins/page.tsx")!;
  const expressions: ts.CallExpression[] = [];
  function visit(node: ts.Node) {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const receiver = node.expression.expression;
      if (node.expression.name.text === "replace" && ts.isCallExpression(receiver) && receiver.expression.getText(source) === "t" && ts.isStringLiteral(receiver.arguments[0]) && receiver.arguments[0].text === key) expressions.push(node);
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
  assert.equal(expressions.length, 1, `expected one production expression for ${key}`);
  const code = ts.transpileModule(`(${expressions[0].getText(source)})`, { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;
  return runInNewContext(code, { t: translate, ...variables });
}

type Component = (props: Record<string, unknown>) => ReactElement;

// Use existing React/TypeScript dependencies; no browser or additional test runtime.
function load(file: string, options: { states?: unknown[]; translate?: (key: string) => string } = {}) {
  const updates: Array<{ index: number; value: unknown }> = [];
  let index = 0;
  const react = {
    ...React,
    useEffect: () => {},
    useDeferredValue: (value: unknown) => value,
    useRef: (value: unknown) => ({ current: value }),
    useState: (initial: unknown) => {
      const current = index++;
      const value = options.states?.[current] ?? (typeof initial === "function" ? initial() : initial);
      return [value, (next: unknown) => updates.push({ index: current, value: next })];
    },
  };
  const exports: Record<string, Component> = {};
  const code = ts.transpileModule(sources.get(file)!.text, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.React, esModuleInterop: true },
  }).outputText;
  runInNewContext(code, {
    exports,
    require: (name: string) => {
      if (name === "react") return react;
      if (name === "@/i18n") return { t: options.translate ?? translate };
      if (name === "@/i18n/locale") return { currentLocale: () => "en", formatDateTime: (_locale: string, value: unknown) => String(value) };
      if (name === "lucide-react") return new Proxy({}, { get: () => "svg" });
      if (name === "next/link") return (props: Record<string, unknown>) => React.createElement("a", props);
      if (name === "next/navigation") return { useSearchParams: () => new URLSearchParams() };
      if (name === "@/components/AppShell") return { AppShell: (props: { children: React.ReactNode }) => React.createElement("div", null, props.children) };
      if (name === "@/components/SchemaConfigForm") return { SchemaConfigForm: "schema-form" };
      if (name === "./install-sections") return { ArchiveInstallSection: "archive-section", YamlInstallSection: "yaml-section" };
      if (name === "./marketplace-section") return load("app/plugins/marketplace-section.tsx", options).exports;
      if (name === "./jobs-section") return load("app/plugins/jobs-section.tsx", options).exports;
      if (name === "./badge-class") return load("app/plugins/badge-class.ts", options).exports;
      if (name === "@/lib/marketplace-badges") return badges;
      if (name === "@/lib/marketplace") return marketplace;
      if (name === "@/lib/api-client") return { api: {} };
      if (name === "@/lib/auth-context") return { useAuth: () => ({ hasRole: () => true }) };
      if (name === "@/lib/use-dialog-focus") return { useDialogFocus: () => undefined };
      throw new Error(`Unexpected import ${name}`);
    },
  });
  return { exports, updates };
}

function elements(node: unknown): ReactElement<Record<string, unknown>>[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!React.isValidElement<Record<string, unknown>>(node)) return [];
  if (typeof node.type === "function") return elements((node.type as Component)(node.props));
  return [node, ...elements(node.props.children)];
}

test("plugin catalogue has unique keys and all static and filter references resolve", () => {
  const json = ts.parseJsonText("en.json", catalogueText);
  function unique(node: ts.Node) {
    if (ts.isObjectLiteralExpression(node)) {
      const names = node.properties.map((property) => property.name!.getText(json));
      assert.equal(new Set(names).size, names.length);
    }
    ts.forEachChild(node, unique);
  }
  unique(json);
  for (const source of sources.values()) {
    function visit(node: ts.Node) {
      if (ts.isCallExpression(node) && ["t", "translate"].includes(node.expression.getText(source)) && ts.isStringLiteral(node.arguments[0])) assert.notEqual(translate(node.arguments[0].text), "", node.arguments[0].text);
      ts.forEachChild(node, visit);
    }
    visit(source);
  }
  for (const kind of ["all", "verified", "unverified", "installed", "updates", "platform", "compliance"]) assert.equal(translate(`plugins.marketplaceFilter.${kind}`), kind);
});

const unusual = "$&$1$`$' {name} {version} {commit} {state} <plugin>";

test("installation notices preserve literal names, versions and review wording", () => {
  for (const isReviewed of [false, true]) {
    for (const shortSha of ["", "123abcd"]) {
      const installed = { name: unusual, version: "{name} $&", plugin_type: "platform", plugin_id: "vendor.{version}" };
      assert.equal(
        message("plugins.marketplaceInstalledNotice", { warning: { isReviewed }, res: { installed }, shortSha }),
        `${isReviewed ? "Installed reviewed plugin" : "Installed unreviewed community plugin"} '${installed.name}' v${installed.version}${shortSha ? ` (@${shortSha})` : ""} persistently.`,
      );
      assert.equal(message("plugins.archiveInstalledNotice", { res: { installed } }), `Installed platform plugin '${installed.name}' (${installed.plugin_id}) persistently to disk.`);
    }
  }
});

test("connection and framework notices replace only the original template placeholders", () => {
  for (const enabled of [false, true]) assert.equal(message("plugins.connectionStateNotice", { inst: { display_name: unusual, enabled } }), `${unusual} ${enabled ? "disabled" : "enabled"}.`);
  const p = { framework: unusual + " {controls}", framework_version: "{framework} $1" };
  assert.equal(message("plugins.frameworkLabel", { p, meta: { control_count: 3 } }), `Framework: ${p.framework} v${p.framework_version} (3 controls)`);
  assert.equal(message("plugins.healthOkNotice", { res: { message: unusual } }), `Health check OK: ${unusual}`);
});

test("translated marketplace filter labels keep their underlying values and click behavior", () => {
  const page = load("app/plugins/page.tsx", { translate: (key) => key.startsWith("plugins.marketplaceFilter.") ? `localized:${key.split(".").at(-1)}` : translate(key) });
  const buttons = elements(page.exports.default({})).filter((element) => element.type === "button");
  for (const kind of ["all", "verified", "unverified", "installed", "updates"]) {
    const button = buttons.find((element) => element.props.children === `localized:${kind}`)!;
    assert.ok(button, kind);
    assert.equal(button.key, kind);
    (button.props.onClick as () => void)();
    assert.equal(page.updates.at(-1)?.value, kind);
  }
});

test("installation instructions preserve code, emphasis, trust acknowledgement and file filters", () => {
  const sections = load("app/plugins/install-sections.tsx").exports;
  const archive = sections.ArchiveInstallSection({ archiveFile: null, archiveTrustAck: false, busy: false, archiveInputRef: { current: null }, onFileChange: () => {}, onTrustAckChange: () => {}, onCancel: () => {}, onSubmit: () => {} });
  const html = renderToStaticMarkup(archive);
  assert.match(html, /<strong>Platform<\/strong>/);
  assert.match(html, /<strong>Compliance<\/strong>/);
  assert.match(html, /<code[^>]*>dist\/plugin\.js<\/code>/);
  assert.match(html, /<strong>plugin isolation and resource limits for this host<\/strong>/);
  assert.match(html, /cannot read the database, other plugins&#x27; data or host secrets/);
  assert.match(html, /reach only their declared allowed_hosts over HTTPS/);
  const archiveElements = elements(archive);
  assert.equal(archiveElements.find((element) => element.props.type === "file")?.props.accept, ".tar.gz,.tgz,.zip");
  assert.equal(archiveElements.find((element) => element.props.type === "submit")?.props.disabled, true);
  const yaml = sections.YamlInstallSection({ manifestYaml: "schema_version: 1", controlsYaml: "controls: []", yamlTrustAck: true, busy: false, onManifestChange: () => {}, onControlsChange: () => {}, onTrustAckChange: () => {}, onCancel: () => {}, onSubmit: () => {} });
  const yamlHtml = renderToStaticMarkup(yaml);
  assert.match(yamlHtml, /<code[^>]*>manifest\.yaml<\/code>/);
  assert.match(yamlHtml, /<strong>plugin isolation and resource limits for this host<\/strong>/);
  assert.match(yamlHtml, /network access is limited to declared allowed_hosts/);
  assert.equal(elements(yaml).find((element) => element.props.type === "submit")?.props.disabled, false);
});

test("required-field validation preserves manifest labels in every validation branch", async () => {
  for (const field of [
    { name: "token", type: "string", secret: true },
    { name: "limit", type: "integer", secret: false },
    { name: "account", type: "string", secret: false },
  ]) {
    const form = load("components/SchemaConfigForm.tsx");
    let submitted = false;
    const tree = form.exports.SchemaConfigForm({ manifest: { name: "Plugin", config_schema: [{ ...field, label: unusual, required: true, options: [] }], permissions: [] }, submitting: false, onCancel: () => {}, onSubmit: async () => { submitted = true; } });
    await (tree.props as { onSubmit: (event: { preventDefault: () => void }) => Promise<void> }).onSubmit({ preventDefault: () => {} });
    assert.equal(form.updates.at(-1)?.value, `Field "${unusual}" is required.`);
    assert.equal(submitted, false);
  }
});

test("configuration keeps manifest labels, placeholders, option values and secret handling", async () => {
  for (const mode of ["create", "edit"]) {
    const form = load("components/SchemaConfigForm.tsx", { states: [undefined, undefined, { account: unusual, token: "secret-value" }] });
    let submitted: unknown;
    const tree = form.exports.SchemaConfigForm({ mode, manifest: { name: "Plugin", config_schema: [
      { name: "account", label: unusual, type: "select", options: [unusual], required: true, secret: false },
      { name: "token", label: "Manifest secret", placeholder: unusual, type: "string", required: true, secret: true },
    ], permissions: [] }, submitting: false, onCancel: () => {}, onSubmit: async (payload: unknown) => { submitted = payload; } });
    const nodes = elements(tree);
    assert.equal(nodes.find((element) => element.type === "option" && element.props.value === unusual)?.props.children, unusual);
    assert.equal(nodes.find((element) => element.props.id === "cfg-token")?.props.placeholder, mode === "create" ? unusual : undefined);
    await (tree.props as { onSubmit: (event: { preventDefault: () => void }) => Promise<void> }).onSubmit({ preventDefault: () => {} });
    assert.deepEqual(JSON.parse(JSON.stringify(submitted)), { display_name: "Plugin", config: { account: unusual }, secrets: mode === "create" ? { token: "secret-value" } : {}, schedule_cron: "0 */6 * * *" });
  }
});
