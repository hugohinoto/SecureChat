import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import { translateText } from "../public/i18n.js";

const read = path => readFile(new URL(path, import.meta.url), "utf8");

function assetVersion(html, asset) {
  const match = html.match(new RegExp(asset.replaceAll(".", "\\.") + "\\?v=([A-Za-z0-9._-]+)"));
  assert.ok(match, `${asset} must be referenced with a ?v= version`);
  return match[1];
}

test("SecureDrop loads the same seasonal theme assets and version as Chat", async () => {
  const [chat, drop] = await Promise.all([
    read("../public/index.html"),
    read("../public/secure-drop.html")
  ]);
  for (const asset of ["/christmas-theme.css", "/christmas-theme.js"]) {
    assert.equal(
      assetVersion(drop, asset),
      assetVersion(chat, asset),
      `${asset} version must match Chat so both pages share one cached copy`
    );
  }
  // Theme CSS loads after the SecureDrop stylesheet so seasonal accents win,
  // mirroring Chat where it loads last.
  assert.ok(
    drop.indexOf("christmas-theme.css") > drop.indexOf("secure-drop-service.css"),
    "christmas-theme.css must load after secure-drop-service.css"
  );
  // The theme module inserts its greeting after .brand and its toggle before
  // .language-control inside the shared sidebar; both hooks must exist, and
  // the stored choice (securechat-season-theme) is shared with Chat.
  const sidebar = drop.match(/<aside class="workspace-sidebar glass-panel"[\s\S]*?<\/aside>/)[0];
  assert.match(sidebar, /class="brand"/);
  assert.match(sidebar, /class="language-control"/);
  assert.match(sidebar, /data-language-selector/);
  const theme = await read("../public/christmas-theme.js");
  assert.match(theme, /securechat-season-theme/);
  assert.match(theme, /\.workspace-sidebar \.language-control/);
});

test("SecureDrop stays light: no chat-only assets are loaded", async () => {
  const [drop, dropApp] = await Promise.all([
    read("../public/secure-drop.html"),
    read("../public/secure-drop-app.js")
  ]);
  for (const asset of [
    "/app.js", "chat-panel-refresh.css", "chat-readability.css",
    "mobile-layout-fix.css", "crypto-v2.bundle.js"
  ]) {
    assert.ok(!drop.includes(asset), `SecureDrop must not load ${asset}`);
  }
  assert.doesNotMatch(dropApp, /crypto-v2|christmas-theme/);
});

test("season toggle and greeting copy translate in every locale and round-trip", () => {
  // Exact strings christmas-theme.js renders into the sidebar.
  const strings = [
    "🎄 クリスマステーマ: オン",
    "🎍 年越しテーマ: オフ（プレビュー）",
    "🎄 クリスマステーマをオフにする",
    "🎍 年越しテーマをオンにする（期間外プレビュー）",
    "🎄 メリークリスマス！",
    "Merry Christmas · 12/20–12/26 期間限定テーマ",
    "🎍 よいお年を",
    "🔔 大晦日ですね",
    "🎍 あけましておめでとうございます",
    "年越しテーマ 12/27–1/3"
  ];
  for (const locale of ["en", "zh", "ko", "es"]) {
    for (const source of strings) {
      const translated = translateText(source, locale);
      assert.notEqual(translated, source, `${locale} must translate: ${source}`);
      assert.equal(
        translateText(translated, "ja"),
        source,
        `${locale} -> ja must round-trip: ${source}`
      );
    }
  }
});

test("SecureDrop components use the shared chat design tokens", async () => {
  const css = await read("../public/secure-drop-service.css");
  // Shared --sc-* tokens instead of one-off colors.
  for (const token of ["--sc-text", "--sc-muted", "--sc-border-strong", "--sc-success", "--sc-warning"]) {
    assert.ok(css.includes(`var(${token})`), `service CSS must use var(${token})`);
  }
  // Primary button matches .chat-panel .send-button; toast matches .toast.
  assert.match(css, /\.service-primary-button[^{]*\{[^}]*linear-gradient\(135deg, #9be8ed, #79c9dc\)/);
  assert.match(css, /\.service-toast \{[^}]*right: 18px;[^}]*border-radius: 12px;/);
  // Seasonal accents cover SecureDrop components for both seasons.
  for (const season of ["christmas-theme", "newyear-theme"]) {
    assert.match(css, new RegExp(`html\\.${season} \\.service-hero`));
    assert.match(css, new RegExp(`html\\.${season} \\.service-primary-button`));
    assert.match(css, new RegExp(`html\\.${season} \\.service-card`));
  }
  // The changed stylesheet is cache-busted from the page.
  const drop = await read("../public/secure-drop.html");
  assert.notEqual(assetVersion(drop, "/secure-drop-service.css"), "20261223-cache1");
});

test("mobile SecureDrop keeps the season row in explicit sidebar grid rows", async () => {
  const css = await read("../public/secure-drop-service.css");
  // Same final row sizing as Chat's mobile-layout-fix season row.
  assert.match(css, /grid-template-rows: 34px 37px minmax\(52px, auto\) 33px/);
  assert.match(css, /\.christmas-greeting-sidebar \{[^}]*grid-row: 3;/);
  assert.match(css, /\.christmas-toggle \{[^}]*grid-row: 3;/);
  assert.match(css, /\.language-control \{[^}]*grid-row: 4;/);
  assert.match(css, /\.profile-card \{[^}]*grid-row: 4;/);
  assert.match(css, /@media \(max-width: 380px\)[\s\S]*?grid-template-rows: 32px 35px minmax\(48px, auto\) 31px/);
  // Touch targets, safe areas and no iOS focus zoom on the recipient select.
  assert.match(css, /\.service-view-tabs button \{ min-height: 44px;/);
  assert.match(css, /\.service-field select \{ min-height: 46px; font-size: 16px; \}/);
  assert.match(css, /env\(safe-area-inset-bottom\)/);
  // Collapsed desktop sidebar hides the greeting/toggle like the language control.
  assert.match(css, /is-sidebar-collapsed[^{]*\.christmas-toggle \{\s*display: none !important;/);
});
