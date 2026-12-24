import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const read = path => readFile(new URL(path, import.meta.url), "utf8");

test("admin console exposes OIDC client registration, list, and disable UI", async () => {
  const html = await read("../public/admin.html");
  const js = await read("../public/admin.js");
  for (const id of [
    "oidc-panel", "oidc-client-form", "oidc-client-name", "oidc-redirect-uris",
    "oidc-client-type", "oidc-scope-profile", "oidc-create", "oidc-created",
    "oidc-created-id", "oidc-created-secret", "oidc-copy-id",
    "oidc-copy-secret", "oidc-created-close", "oidc-clients",
    "refresh-oidc-clients", "oidc-error", "oidc-created-title"
  ]) {
    assert.ok(html.includes(`id="${id}"`), "missing OIDC admin element: " + id);
  }
  assert.match(html, /href="#oidc-panel"/);
  assert.match(js, /"oidc-panel"/);
  assert.match(js, /api\("\/api\/admin\/oauth-clients"\)/);
  assert.match(js, /api\("\/api\/admin\/oauth-clients",\{method:"POST"/);
  assert.match(js, /method:"DELETE"/);
  assert.match(js, /encodeURIComponent\(client\.clientId\)/);
  // Confirmation before disabling, and only for active clients.
  assert.match(js, /admin\.oidc\.disableConfirm/);
  assert.match(js, /client\.status==="active"/);
  // Secret rotation: active confidential clients only, confirmed first,
  // result reuses the one-time credential display.
  assert.match(js, /client\.confidential/);
  assert.match(js, /admin\.oidc\.rotateConfirm/);
  assert.match(js, /\/rotate-secret/);
  assert.match(js, /showOidcCredential\(rotated,"admin\.oidc\.rotatedTitle"\)/);
  assert.match(js, /showOidcCredential\(created,"admin\.oidc\.createdTitle"\)/);
});

test("OIDC secret is shown once in memory and never persisted", async () => {
  const js = await read("../public/admin.js");
  const oidcSection = js.slice(js.indexOf("function oidcErrorText"),
    js.indexOf("async function loadLogs"));
  assert.doesNotMatch(oidcSection, /localStorage|sessionStorage/);
  assert.doesNotMatch(oidcSection, /innerHTML/);
  // Rendered client data goes through textContent and is excluded from the
  // i18n text translator so names/URIs/secrets are never rewritten.
  assert.match(oidcSection, /dataset\.userContent="true"/);
  assert.match(js, /clearOidcCreated\(\);showOidcError\(null\)/);
  const html = await read("../public/admin.html");
  assert.match(html, /id="oidc-created-secret" readonly data-user-content="true"/);
  assert.match(html, /admin\.oidc\.secretWarning/);
});

test("OIDC admin errors are localized by server error code", async () => {
  const js = await read("../public/admin.js");
  for (const code of [
    "ADMIN_REAUTH_REQUIRED", "INVALID_CLIENT_NAME",
    "INVALID_REDIRECT_URIS", "INVALID_SCOPE", "CLIENT_NOT_FOUND",
    "CLIENT_DISABLED", "CLIENT_NOT_CONFIDENTIAL", "CLIENT_NOT_ROTATABLE"
  ]) {
    assert.ok(js.includes(`code==="${code}"`), "missing error mapping: " + code);
  }
  assert.match(js, /error\.code=data\.error/);
});

test("OIDC admin strings exist in every locale", async () => {
  const { translations, SUPPORTED_LOCALES } =
    await import("../public/i18n.js?admin-oidc-locale-test");
  const keys = Object.keys(translations.ja).filter(key => key.startsWith("admin.oidc."));
  assert.ok(keys.length >= 40, "expected the OIDC admin string set");
  for (const locale of SUPPORTED_LOCALES) {
    for (const key of keys) {
      assert.equal(typeof translations[locale][key], "string",
        `${locale} is missing ${key}`);
      assert.ok(translations[locale][key].length > 0, `${locale} ${key} is empty`);
    }
  }
});
