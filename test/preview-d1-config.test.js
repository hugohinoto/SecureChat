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
