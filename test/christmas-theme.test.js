import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import {
  isChristmasSeason,
  resolveChristmasTheme
} from "../public/christmas-theme.js";

const read = path => readFile(new URL(path, import.meta.url), "utf8");

// JST is UTC+9, so Dec 20 00:00 JST == Dec 19 15:00 UTC.
test("christmas season is Dec 20-26 in Asia/Tokyo", () => {
  assert.equal(isChristmasSeason(new Date("2026-12-19T14:59:59Z")), false);
  assert.equal(isChristmasSeason(new Date("2026-12-19T15:00:00Z")), true);
  assert.equal(isChristmasSeason(new Date("2026-12-25T03:00:00Z")), true);
  assert.equal(isChristmasSeason(new Date("2026-12-26T14:59:59Z")), true);
  assert.equal(isChristmasSeason(new Date("2026-12-26T15:00:00Z")), false);
  assert.equal(isChristmasSeason(new Date("2026-11-25T03:00:00Z")), false);
  assert.equal(isChristmasSeason(new Date("2027-01-01T03:00:00Z")), false);
});

test("manual choice overrides the season, otherwise auto", () => {
  const inSeason = new Date("2026-12-24T03:00:00Z");
  const outOfSeason = new Date("2026-12-18T03:00:00Z");
  assert.equal(resolveChristmasTheme("on", outOfSeason), true);
  assert.equal(resolveChristmasTheme("off", inSeason), false);
  assert.equal(resolveChristmasTheme(null, inSeason), true);
  assert.equal(resolveChristmasTheme(null, outOfSeason), false);
  assert.equal(resolveChristmasTheme("garbage", inSeason), true);
});

test("christmas theme assets are loaded by the chat page", async () => {
  const html = await read("../public/index.html");
  assert.match(html, /href="\/christmas-theme\.css(?:\?v=[A-Za-z0-9._-]+)?"/);
  assert.match(html, /src="\/christmas-theme\.js(?:\?v=[A-Za-z0-9._-]+)?"/);
  // Loaded after the mobile layout correction so seasonal accents win.
  assert.ok(
    html.indexOf("christmas-theme.css") > html.indexOf("mobile-layout-fix.css"),
    "christmas-theme.css must load after mobile-layout-fix.css"
  );
});

test("christmas theme stays visual-only and CSP-safe", async () => {
  const js = await read("../public/christmas-theme.js");
  const css = await read("../public/christmas-theme.css");
  // No network, no external resources, no inline-style injection tricks.
  assert.doesNotMatch(js, /fetch\(|XMLHttpRequest|WebSocket|https?:\/\//);
  assert.doesNotMatch(css, /@import|url\(|https?:\/\//);
  // Decorations must never block chat interaction.
  assert.match(css, /\.christmas-snow\s*\{[^}]*pointer-events:\s*none/);
  assert.match(css, /\.christmas-garland\s*\{[^}]*pointer-events:\s*none/);
  // Reduced-motion users get no snow and no twinkling.
  assert.match(js, /prefers-reduced-motion/);
  assert.match(css, /@media \(prefers-reduced-motion: reduce\)/);
  // Choice is stored locally only.
  assert.match(js, /localStorage/);
});
