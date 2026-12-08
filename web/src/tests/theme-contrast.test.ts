import assert from "node:assert/strict";
import test from "node:test";
import { JSDOM } from "jsdom";
import axe from "axe-core";
import {
  THEME_PRESETS,
  contrastRatio,
  enforceContrastLock,
  oklchToHex,
  validateThemeJSON,
} from "../lib/theme-utils.ts";

test("WCAG AAA High-Contrast theme meets >= 7:1 across all foreground/surface pairs", () => {
  const aaa = THEME_PRESETS["wcag-aaa"];
  assert.equal(aaa.canvas, "#000000");
  assert.equal(aaa.surface, "#0A0A0A");
  assert.equal(aaa.border, "#FFFFFF");
  assert.equal(aaa.accent, "#FFCC00");

  assert.ok(contrastRatio(aaa.text, aaa.canvas) >= 7.0);
  assert.ok(contrastRatio(aaa.text, aaa.surface) >= 7.0);
  assert.ok(contrastRatio(aaa.accent, aaa.canvas) >= 7.0);
  assert.ok(contrastRatio(aaa.accent, aaa.surface) >= 7.0);
  assert.ok(contrastRatio(aaa.accentFg, aaa.accent) >= 7.0);
});

test("All 4 theme presets match exact blueprint hexes and >= 4.5:1 text contrast", () => {
  assert.equal(THEME_PRESETS.obsidian.accent, "#38BDF8");
  assert.equal(THEME_PRESETS.tactical.accent, "#F59E0B");
  assert.equal(THEME_PRESETS.clinical.accent, "#2563EB");
  for (const [id, p] of Object.entries(THEME_PRESETS)) {
    const ratio = contrastRatio(p.text, p.surface);
    assert.ok(ratio >= 4.5, `Theme ${id} text/surface ratio ${ratio} < 4.5`);
  }
});

test("OKLCH Contrast Lock adjusts low-contrast accent up to >= 4.5:1 AA and >= 7:1 AAA", () => {
  const darkHex = oklchToHex(0.25, 0.08, 240);
  const lockedAA = enforceContrastLock(darkHex, "#111114", 4.5);
  assert.ok(lockedAA.ratio >= 4.5, `Expected >= 4.5, got ${lockedAA.ratio}`);
  const lockedAAA = enforceContrastLock(darkHex, "#0A0A0A", 7.0);
  assert.ok(lockedAAA.ratio >= 7.0, `Expected >= 7.0, got ${lockedAAA.ratio}`);
});

test("Theme JSON validator round-trips valid schema and rejects invalid input", () => {
  const valid = JSON.stringify({
    theme: "tactical",
    customAccentHex: "#F59E0B",
    contrastFloor: 4.5,
    density: "compact",
    radius: "sharp",
    motion: "reduced",
  });
  const parsed = validateThemeJSON(valid);
  assert.equal(parsed.theme, "tactical");
  assert.throws(() => validateThemeJSON(`{"theme":"evil","density":"compact","radius":"sharp","motion":"full"}`));
});

test("axe-core finds zero serious/critical violations on core shell & badge markup", async () => {
  const dom = new JSDOM(`<!doctype html>
  <html lang="en">
    <head><title>llmsecurityedge_verse</title></head>
    <body>
      <header><button type="button">Command Palette</button></header>
      <main>
        <h1>Interactive Firewall Playground</h1>
        <section aria-label="7-Stage Deterministic Firewall Pipeline">
          <div role="list">
            <div role="listitem">Stage 1: ALLOW (12us)</div>
            <div role="listitem">Stage 6: HITL_HOLD (18us)</div>
          </div>
        </section>
      </main>
    </body>
  </html>`);

  const results = await axe.run(dom.window.document.documentElement, {
    rules: { "color-contrast": { enabled: false } }, // jsdom lacks full CSS computed color layout; contrast checked programmatically above
  });
  const severe = results.violations.filter((v) => v.impact === "critical" || v.impact === "serious");
  assert.equal(severe.length, 0, JSON.stringify(severe));
});
