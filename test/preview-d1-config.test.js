import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const wrangler = JSON.parse(readFileSync(new URL("../wrangler.jsonc", import.meta.url), "utf8"));
const migrationConfig = JSON.parse(readFileSync(new URL("../wrangler.preview-migrations.jsonc", import.meta.url), "utf8"));

test("Worker Previews use an isolated D1 database, never production D1", () => {
  const production = wrangler.d1_databases.find((database) => database.binding === "DB");
  const preview = wrangler.previews?.d1_databases?.find((database) => database.binding === "DB");
  const migration = migrationConfig.d1_databases.find((database) => database.binding === "PREVIEW_DB");

  assert.ok(production?.database_id, "production D1 binding is configured");
  assert.ok(preview?.database_id, "Preview D1 binding is configured");
  assert.notEqual(preview.database_id, production.database_id);
  assert.equal(preview.database_name, "securechat-preview");
  assert.equal(migration.database_id, preview.database_id);
  assert.equal(migration.migrations_dir, "database/d1-migrations");
});

test("Worker Preview runtime flags are explicitly configured", () => {
  assert.equal(wrangler.previews.vars.APP_DATA_ENCRYPTION_ACTIVE_VERSION, "2");
  assert.equal(wrangler.previews.vars.SECURECHAT_CRYPTO_V2_ENABLED, "true");
});

test("Preview bootstrap is enabled only for an empty preview database and is first-user-only", () => {
  const worker = readFileSync(new URL("../worker/index.js", import.meta.url), "utf8");
  const app = readFileSync(new URL("../public/app.js", import.meta.url), "utf8");

  assert.equal(wrangler.vars.SECURECHAT_PREVIEW_BOOTSTRAP, undefined,
    "the production environment must not enable preview bootstrap");
  assert.equal(wrangler.previews.vars.SECURECHAT_PREVIEW_BOOTSTRAP, "true");
  assert.ok(worker.includes('env.SECURECHAT_PREVIEW_BOOTSTRAP === "true"'));
  assert.ok(worker.includes("SELECT COUNT(*) AS count FROM users"));
  assert.ok(worker.includes("WHERE NOT EXISTS (SELECT 1 FROM users) RETURNING id"),
    "the bootstrap insert must be atomic and allow only the first account");
  assert.ok(app.includes("health.previewBootstrapAvailable === true"));
  assert.ok(app.includes("registering&&!previewBootstrapAvailable&&!el.inviteCode.value.trim()"));
});

test("Matrix Crypto WASM loads from the explicit deployed public asset path", () => {
  const cryptoClient = readFileSync(new URL("../public/crypto-v2.js", import.meta.url), "utf8");
  const buildScript = readFileSync(new URL("../scripts/build-crypto-v2.js", import.meta.url), "utf8");

  assert.ok(cryptoClient.includes('initAsync(new URL("/pkg/matrix_sdk_crypto_wasm_bg.wasm", window.location.origin))'));
  assert.ok(buildScript.includes('resolve("public/pkg", wasmFileName)') ||
    buildScript.includes('resolve(wasmOutputDirectory, wasmFileName)'));
  assert.ok(buildScript.includes('const wasmFileName = "matrix_sdk_crypto_wasm_bg.wasm"'));
});
