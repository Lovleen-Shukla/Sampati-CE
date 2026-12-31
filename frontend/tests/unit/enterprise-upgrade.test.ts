// Run with: npm run test:unit
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { ENTERPRISE_HINT_SURFACES, ENTERPRISE_URL } from "../../src/lib/enterprise.ts";

const src = (path: string) => readFileSync(new URL(`../../src/${path}`, import.meta.url), "utf8");
const catalogue = JSON.parse(readFileSync(new URL("../../src/i18n/en.json", import.meta.url), "utf8"));

describe("enterprise upgrade path", () => {
  it("links to the pricing/contact destination named in docs, with no invented price", () => {
    assert.equal(ENTERPRISE_URL, "https://vayuxsystems.com");
    const copy = JSON.stringify(catalogue.enterprise);
    assert.doesNotMatch(copy, /₹|\$\d|per month|\/mo\b/i);
    assert.match(catalogue.enterprise.linkLabel, /pricing & contact/i);
  });

  it("every EE hint surface renders the one-click link, visible not hover-only", () => {
    const surfaces: Record<string, string> = {
      "client-switcher": src("components/AppShell.tsx"),
      settings: src("components/EnterpriseUpgrade.tsx") + src("app/settings/page.tsx"),
      login: src("app/login/page.tsx"),
      "framework-packs": src("app/controls/page.tsx"),
      demo: src("components/DemoBanner.tsx"),
    };
    for (const surface of ENTERPRISE_HINT_SURFACES) {
      assert.match(surfaces[surface], new RegExp(`surface="${surface}"`), surface);
    }
    const component = src("components/EnterpriseUpgrade.tsx");
    assert.match(component, /href=\{ENTERPRISE_URL\}/);
    assert.doesNotMatch(component, /title=|group-hover|hover:opacity/);
  });

  it("explains data migration and the framework-pack gap in plain words", () => {
    assert.match(catalogue.enterprise.migrationBody, /backup and export/i);
    assert.match(catalogue.enterprise.migrationBody, /secrets are re-entered/i);
    assert.match(catalogue.enterprise.frameworkNote, /60\+ framework packs/);
    assert.match(catalogue.enterprise.demoCreateWorkspace, /Create your own workspace/);
  });

  it("does not nag: no modal, toast or timed prompt in the upgrade component", () => {
    const component = src("components/EnterpriseUpgrade.tsx");
    assert.doesNotMatch(component, /dialog|modal|toast|setTimeout|setInterval|confirm\(/i);
  });
});
