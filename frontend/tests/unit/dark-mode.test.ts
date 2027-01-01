// Run with: npm run test:unit
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { resolveTheme, THEME_INIT_SCRIPT, THEME_STORAGE_KEY } from "../../src/lib/theme.ts";

const srcRoot = new URL("../../src/", import.meta.url).pathname;

function tsxFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return tsxFiles(path);
    return entry.name.endsWith(".tsx") ? [path] : [];
  });
}

// Hard-coded light surfaces/text that would leave white cards behind in
// dark mode. Opacity whites on ink/accent panels (bg-white/10,
// text-white) and ink code blocks (bg-navy-950) are intentional and
// readable in both themes, so they are not listed here.
const FORBIDDEN: Array<[RegExp, string]> = [
  [/\bbg-white(?![\w/-])/, "bg-card"],
  [/\b(?:bg|text|border|divide|ring|fill|stroke)-slate-\d+/, "a semantic token (bg-card, text-muted, border-line, ...)"],
  [/\bbg-(?:rose|emerald|amber|violet|saffron)-(?:50|100)\b/, "a status soft token (bg-danger-soft, bg-accent-soft, ...)"],
  [/\btext-(?:rose|emerald|amber|violet|saffron)-[6-9]00\b/, "a status strong token (text-danger-strong, ...)"],
  [/\bborder-(?:rose|emerald|amber|violet|saffron)-[23]00\b/, "a status line token (border-danger-line, ...)"],
  [/\btext-navy-[6-9]00\b/, "text-primary"],
  [/\bbg-navy-(?:50|100|500|600|700)\b/, "bg-surface-muted / bg-faint / bg-action"],
  [/\bbg-\[#fafaf7\]/i, "bg-surface"],
];

describe("dark mode guard", () => {
  it("no dashboard screen hard-codes a light surface or text colour", () => {
    const offenders: string[] = [];
    for (const file of [...tsxFiles(join(srcRoot, "app")), ...tsxFiles(join(srcRoot, "components"))]) {
      const source = readFileSync(file, "utf8");
      source.split("\n").forEach((line, index) => {
        for (const [pattern, replacement] of FORBIDDEN) {
          if (pattern.test(line)) {
            offenders.push(
              `${file.slice(srcRoot.length)}:${index + 1} uses ${line.match(pattern)?.[0]} — use ${replacement}`,
            );
          }
        }
      });
    }
    assert.deepEqual(offenders, []);
  });

  it("theme preference: explicit choice wins, otherwise the OS decides", () => {
    assert.equal(resolveTheme("dark", false), "dark");
    assert.equal(resolveTheme("light", true), "light");
    assert.equal(resolveTheme("system", true), "dark");
    assert.equal(resolveTheme("system", false), "light");
    // The pre-paint script reads the same storage key the toggle writes,
    // so the choice survives reload and sign-in without a light flash.
    assert.ok(THEME_INIT_SCRIPT.includes(THEME_STORAGE_KEY));
    assert.ok(THEME_INIT_SCRIPT.includes("prefers-color-scheme: dark"));
  });
});

function tokenBlock(globals: string, selector: string): Record<string, string> {
  const start = globals.indexOf(selector);
  assert.notEqual(start, -1, `missing ${selector}`);
  const block = globals.slice(start, globals.indexOf("}", start));
  const tokens: Record<string, string> = {};
  for (const match of block.matchAll(/(--[\w-]+):\s*(#[0-9a-f]{6})/gi)) {
    tokens[match[1]] = match[2];
  }
  return tokens;
}

function luminance(hex: string): number {
  const channel = (value: number) => {
    const s = value / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  const [r, g, b] = [1, 3, 5].map((i) => channel(parseInt(hex.slice(i, i + 2), 16)));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

describe("theme contrast (WCAG AA, normal text)", () => {
  const globals = readFileSync(join(srcRoot, "app/globals.css"), "utf8");
  const themes: Array<[string, Record<string, string>]> = [
    ["light", tokenBlock(globals, ":root {")],
    ["dark", tokenBlock(globals, '[data-theme="dark"] {')],
  ];
  const pairs: Array<[string, string]> = [
    ["--text-primary", "--surface-bg"],
    ["--text-primary", "--surface-card"],
    ["--text-primary", "--surface-muted"],
    ["--text-muted", "--surface-bg"],
    ["--text-muted", "--surface-card"],
    ["--text-muted", "--surface-muted"],
    ["--text-faint", "--surface-card"],
    ["--accent-strong", "--accent-soft"],
    ["--danger-strong", "--danger-soft"],
    ["--success-strong", "--success-soft"],
    ["--warning-strong", "--warning-soft"],
    ["--info-strong", "--info-soft"],
    ["--action-text", "--action-bg"],
    ["--action-text", "--action-bg-hover"],
  ];

  for (const [name, tokens] of themes) {
    it(`${name} theme text pairs pass 4.5:1`, () => {
      for (const [fg, bg] of pairs) {
        assert.ok(tokens[fg] && tokens[bg], `${name}: missing ${fg} or ${bg}`);
        const ratio = contrast(tokens[fg], tokens[bg]);
        assert.ok(ratio >= 4.5, `${name}: ${fg} on ${bg} is ${ratio.toFixed(2)}:1`);
      }
    });
  }
});
