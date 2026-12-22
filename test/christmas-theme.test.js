import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import {
  fireworksState,
  getSeason,
  greetingFor,
  isChristmasSeason,
  isNewYearSeason,
  msUntilNextJstMidnight,
  resolveChristmasTheme,
  resolveSeasonTheme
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

test("new year season is Dec 27-Jan 3 in Asia/Tokyo", () => {
  // Dec 26 23:59 JST is still Christmas; Dec 27 00:00 JST is New Year.
  assert.equal(getSeason(new Date("2026-12-26T14:59:59Z")), "christmas");
  assert.equal(getSeason(new Date("2026-12-26T15:00:00Z")), "newyear");
  assert.equal(isNewYearSeason(new Date("2026-12-31T03:00:00Z")), true);
  assert.equal(isNewYearSeason(new Date("2027-01-01T03:00:00Z")), true);
  // Jan 3 23:59 JST is still New Year; Jan 4 00:00 JST is back to normal.
  assert.equal(getSeason(new Date("2027-01-03T14:59:59Z")), "newyear");
  assert.equal(getSeason(new Date("2027-01-03T15:00:00Z")), null);
  assert.equal(getSeason(new Date("2026-12-19T14:59:59Z")), null);
  assert.equal(getSeason(new Date("2026-06-15T03:00:00Z")), null);
});

test("manual choice applies only inside its own season", () => {
  const christmas = new Date("2026-12-24T03:00:00Z");
  const newyear = new Date("2026-12-28T03:00:00Z");
  const offChristmas = JSON.stringify({ season: "christmas", choice: "off" });
  const offNewYear = JSON.stringify({ season: "newyear", choice: "off" });
  // Off inside the season stays off; the next season returns to automatic.
  assert.deepEqual(resolveSeasonTheme(offChristmas, null, christmas), {
    season: "christmas",
    enabled: false
  });
  assert.deepEqual(resolveSeasonTheme(offChristmas, null, newyear), {
    season: "newyear",
    enabled: true
  });
  assert.deepEqual(resolveSeasonTheme(offNewYear, null, newyear), {
    season: "newyear",
    enabled: false
  });
  // Automatic when nothing is stored.
  assert.equal(resolveSeasonTheme(null, null, christmas).enabled, true);
  assert.equal(resolveSeasonTheme(null, null, newyear).enabled, true);
  assert.equal(
    resolveSeasonTheme(null, null, new Date("2026-06-15T03:00:00Z")).enabled,
    false
  );
  assert.equal(resolveSeasonTheme("garbage", null, christmas).enabled, true);
});

test("legacy christmas choice never lingers past Dec 26", () => {
  const christmas = new Date("2026-12-24T03:00:00Z");
  const dec27 = new Date("2026-12-26T15:00:00Z"); // Dec 27 00:00 JST
  const outOfSeason = new Date("2026-12-18T03:00:00Z");
  // Inside the season the legacy value is honoured (then migrated).
  assert.equal(resolveSeasonTheme(null, "off", christmas).enabled, false);
  assert.equal(resolveSeasonTheme(null, "on", christmas).enabled, true);
  // A stale legacy "on" must not keep Christmas on Dec 27 or out of season.
  assert.deepEqual(resolveSeasonTheme(null, "on", dec27), {
    season: "newyear",
    enabled: true
  });
  assert.equal(resolveChristmasTheme("on", dec27), false);
  assert.equal(resolveChristmasTheme("on", outOfSeason), false);
  assert.equal(resolveChristmasTheme("off", christmas), false);
  assert.equal(resolveChristmasTheme(null, christmas), true);
});

test("new year greeting changes by date", () => {
  assert.match(
    greetingFor("newyear", new Date("2026-12-28T03:00:00Z")).title,
    /よいお年を/
  );
  assert.match(
    greetingFor("newyear", new Date("2026-12-31T03:00:00Z")).title,
    /大晦日/
  );
  assert.match(
    greetingFor("newyear", new Date("2027-01-01T03:00:00Z")).title,
    /あけましておめでとう/
  );
  assert.match(
    greetingFor("newyear", new Date("2027-01-03T03:00:00Z")).title,
    /あけましておめでとう/
  );
});

test("fireworks window is Dec 31 23:59 to Jan 1 00:05 JST", () => {
  // Dec 31 23:58:59 JST: not yet.
  assert.equal(fireworksState(new Date("2026-12-31T14:58:59Z")), null);
  // Dec 31 23:59:00 JST: countdown starts at 60.
  assert.deepEqual(fireworksState(new Date("2026-12-31T14:59:00Z")), {
    phase: "countdown",
    secondsRemaining: 60
  });
  assert.deepEqual(fireworksState(new Date("2026-12-31T14:59:59Z")), {
    phase: "countdown",
    secondsRemaining: 1
  });
  // Jan 1 00:00:00 JST: celebration until 00:05:00 JST (exclusive).
  assert.equal(
    fireworksState(new Date("2026-12-31T15:00:00Z")).phase,
    "celebration"
  );
  assert.equal(
    fireworksState(new Date("2026-12-31T15:04:59Z")).phase,
    "celebration"
  );
  assert.equal(fireworksState(new Date("2026-12-31T15:05:00Z")), null);
  assert.equal(fireworksState(new Date("2026-12-30T15:00:00Z")), null);
});

test("midnight timer lands just after the next JST midnight", () => {
  // Dec 26 23:59:30 JST -> boundary at Dec 27 00:00 JST, 30s away.
  const ms = msUntilNextJstMidnight(new Date("2026-12-26T14:59:30Z"));
  assert.ok(ms > 30000 && ms < 31000, `expected ~30s, got ${ms}`);
});

test("seasonal theme assets are loaded by the chat page", async () => {
  const html = await read("../public/index.html");
  assert.match(html, /href="\/christmas-theme\.css(?:\?v=[A-Za-z0-9._-]+)?"/);
  assert.match(html, /src="\/christmas-theme\.js(?:\?v=[A-Za-z0-9._-]+)?"/);
  // Loaded after the mobile layout correction so seasonal accents win.
  assert.ok(
    html.indexOf("christmas-theme.css") > html.indexOf("mobile-layout-fix.css"),
    "christmas-theme.css must load after mobile-layout-fix.css"
  );
});

test("seasonal theme stays visual-only and CSP-safe", async () => {
  const js = await read("../public/christmas-theme.js");
  const css = await read("../public/christmas-theme.css");
  // No network, no external resources, no inline-style injection tricks.
  assert.doesNotMatch(js, /fetch\(|XMLHttpRequest|WebSocket|https?:\/\//);
  assert.doesNotMatch(css, /@import|url\(|https?:\/\//);
  // Decorations must never block chat interaction.
  assert.match(css, /\.christmas-snow\s*\{[^}]*pointer-events:\s*none/);
  assert.match(css, /\.christmas-garland\s*\{[^}]*pointer-events:\s*none/);
  assert.match(css, /\.newyear-fireworks\s*\{[^}]*pointer-events:\s*none/);
  assert.match(css, /\.newyear-countdown\s*\{[^}]*pointer-events:\s*none/);
  // Reduced-motion users get no snow, no fireworks canvas, no twinkling.
  assert.match(js, /prefers-reduced-motion/);
  assert.match(css, /@media \(prefers-reduced-motion: reduce\)/);
  // Choice is stored locally only, tagged with its season.
  assert.match(js, /localStorage/);
  assert.match(js, /securechat-season-theme/);
  // Open tabs re-resolve at JST midnight and when returning to the tab.
  assert.match(js, /visibilitychange/);
  assert.match(js, /msUntilNextJstMidnight/);
});
