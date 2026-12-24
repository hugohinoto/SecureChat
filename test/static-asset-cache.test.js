import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const read = (path) => readFile(new URL(path, import.meta.url), "utf8");

// Assets that may be cached long-term. Every reference to them (HTML, JS
// imports, dynamic import) must carry a ?v= version; when a file changes,
// its version must be bumped in every referencing file.
const IMMUTABLE_ASSETS = [
  "/styles.css", "/ui-refresh.css", "/chat-panel-refresh.css",
  "/workspace-shell.css", "/mobile-layout-fix.css", "/christmas-theme.css",
  "/christmas-fair.css", "/admin.css", "/settings.css",
  "/secure-drop-service.css", "/app.js", "/christmas-theme.js",
  "/admin.js", "/settings.js", "/bug-report.js", "/secure-drop-app.js",
  "/i18n.js", "/identity-backup.js", "/identity-fingerprint.js",
  "/crypto-automation.js", "/avatar.js", "/sas.js", "/qr.js",
  "/secure-drop-crypto.js", "/crypto-v2.bundle.js", "/voice-call.js", "/voice-call.css", "/icon.svg"
];

function parseHeadersRules(text) {
  const rules = new Map();
  let current = null;
  for (const line of text.split("\n")) {
    if (!line.trim() || line.trimStart().startsWith("#")) continue;
    if (!/^\s/.test(line)) {
      current = line.trim();
      rules.set(current, []);
    } else if (current) {
      rules.get(current).push(line.trim());
    }
  }
  return rules;
}

test("catch-all rule keeps no-store and the security headers", async () => {
  const rules = parseHeadersRules(await read("../public/_headers"));
  const all = rules.get("/*") || [];
  assert.ok(all.includes("Cache-Control: no-store"));
  for (const header of [
    "Content-Security-Policy:", "X-Content-Type-Options: nosniff",
    "X-Frame-Options: DENY", "Referrer-Policy: no-referrer",
    "Permissions-Policy: camera=(self), microphone=(self), geolocation=()",
    "Strict-Transport-Security: max-age=31536000; includeSubDomains",
    "Cross-Origin-Opener-Policy: same-origin",
    "Cross-Origin-Resource-Policy: same-origin"
  ]) {
    assert.ok(all.some((line) => line.startsWith(header)), `Missing ${header} in /* rule`);
  }
});

test("versioned assets detach no-store before going immutable", async () => {
  const rules = parseHeadersRules(await read("../public/_headers"));
  for (const asset of [...IMMUTABLE_ASSETS, "/avatars/*.svg"]) {
    const lines = rules.get(asset);
    assert.ok(lines, `Missing _headers rule for ${asset}`);
    // Without the detach, Cloudflare comma-joins both Cache-Control values
    // and no-store wins, silently disabling the cache.
    assert.deepEqual(lines, [
      "! Cache-Control",
      "Cache-Control: public, max-age=31536000, immutable"
    ], asset);
  }
});

test("HTML, service worker and manifest are never immutable", async () => {
  const rules = parseHeadersRules(await read("../public/_headers"));
  for (const path of ["/sw.js", "/manifest.webmanifest", "/index.html",
    "/admin.html", "/settings.html", "/secure-drop.html", "/bug-report.html"]) {
    assert.ok(!rules.has(path), `${path} must stay on the /* no-store rule`);
  }
});

test("crypto WASM revalidates instead of being immutable", async () => {
  const rules = parseHeadersRules(await read("../public/_headers"));
  assert.deepEqual(rules.get("/pkg/*"), [
    "! Cache-Control",
    "Cache-Control: public, max-age=0, must-revalidate"
  ]);
});

test("every HTML asset reference carries a version query", async () => {
  for (const page of ["index", "admin", "settings", "secure-drop", "bug-report"]) {
    const html = await read(`../public/${page}.html`);
    for (const match of html.matchAll(/(?:src|href)="(\/[^"]+\.(?:css|js|svg))"/g)) {
      assert.fail(`${page}.html references ${match[1]} without ?v=`);
    }
  }
  const manifest = JSON.parse(await read("../public/manifest.webmanifest"));
  for (const icon of manifest.icons) {
    assert.match(icon.src, /\?v=/, "manifest icon must be versioned");
  }
});

test("every local JS module import carries a version query", async () => {
  for (const file of ["app", "admin", "settings", "bug-report", "secure-drop-app"]) {
    const source = await read(`../public/${file}.js`);
    for (const match of source.matchAll(/from\s+"\.\/([^"]+\.js)"/g)) {
      assert.fail(`${file}.js imports ./${match[1]} without ?v=`);
    }
    for (const match of source.matchAll(/import\("(\/[^"]+\.js)"\)/g)) {
      assert.fail(`${file}.js dynamically imports ${match[1]} without ?v=`);
    }
  }
});

test("worker-served assets are immutable only when versioned", async () => {
  const worker = await read("../worker/index.js");
  const conditional = worker.match(
    /url\.searchParams\.has\("v"\) \? "public, max-age=31536000, immutable" : "no-store"/g
  ) || [];
  assert.equal(conditional.length, 2,
    "workspace-sidebar-controls and chat-readability must both gate immutable on ?v=");
});
