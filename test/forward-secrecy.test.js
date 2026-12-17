import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const read = path => readFile(new URL(path, import.meta.url), "utf8");

test("Crypto v2 rotates Megolm sessions after every message", async () => {
  const crypto = await read("../public/crypto-v2.js");
  assert.match(crypto, /roomSettings\.sessionRotationPeriodMessages = 1/);
  assert.match(crypto, /settings\.rotationPeriodMessages = 1n/);
  assert.match(crypto, /One Megolm session per message/);
});

test("temporary rollback disables V2 while preserving its data and allowing V1 sends", async () => {
  const config = await read("../wrangler.jsonc");
  const worker = await read("../worker/index.js");
  const app = await read("../public/app.js");
  const route = worker.slice(worker.indexOf('if (sub === "messages" && method === "POST")'));
  assert.match(config, /"SECURECHAT_CRYPTO_V2_ENABLED": "false"/);
  assert.match(route, /cryptoV2Required\(env\)/);
  assert.match(config, /"SECURECHAT_CRYPTO_V2_MODE": "optional"/);
  assert.match(route, /'AES-GCM-256'/);
  assert.match(route, /protocol_version, sender_device_id\) VALUES \(\?, \?, \?, \?, \?, 'AES-GCM-256', \?, \?, 1, NULL\)/);
  assert.doesNotMatch(route, /CRYPTO_PROTOCOL_V2_REQUIRED/);
  assert.match(app, /cryptoV2Required = status\.forwardSecrecyRequired === true/);
  assert.match(app, /if\(error\.code==="CRYPTO_V2_DISABLED"\)/);
  assert.match(app, /cryptoV2Required\) \{/);
  assert.match(app, /V2暗号文（現在の一時互換モードでは復号できません。暗号文は保持されています）。/);
  assert.match(app, /一時互換モード v1/);
});

test("health diagnostics and documentation no longer claim forward secrecy is unimplemented", async () => {
  const worker = await read("../worker/index.js");
  const readme = await read("../README.md");
  assert.match(worker, /forwardSecrecy: forwardSecrecyReady/);
  assert.match(worker, /forwardSecrecyStorage: .*"migration-required"/);
  assert.doesNotMatch(worker, /public-key identity verification and forward secrecy are not implemented/);
  assert.match(readme, /V2候補コードではOlm Double Ratchet/);
  assert.match(readme, /端末ストレージ全体が侵害された場合/);
  assert.doesNotMatch(readme, /公開鍵の本人確認、署名済みPreKey Bundleの検証、前方秘匿性/);
});

test("server enforces single-use Megolm session IDs even for stale clients", async () => {
  const worker = await read("../worker/crypto-api.js");
  const migration = await read("../database/d1-migrations/0018_forward_secrecy_sessions.sql");
  assert.match(worker, /INSERT OR IGNORE INTO crypto_used_megolm_sessions/);
  assert.match(worker, /CRYPTO_MEGOLM_SESSION_REUSED/);
  assert.match(worker, /results\?\.\[1\]\?\.meta\?\.changes/);
  assert.match(migration, /PRIMARY KEY \(sender_user_id, sender_device_id, session_id\)/);
  assert.match(migration, /REFERENCES conversations\(id\) ON DELETE CASCADE/);
});

test("forward-secrecy release gate remains disabled and documentation matches it", async () => {
  const config = await read("../wrangler.jsonc");
  const readme = await read("../README.md");
  const status = await read("../docs/security-controls-status.md");
  const review = await read("../docs/forward-secrecy-integration-review.md");
  const deployment = await read("../docs/deployment.md");
  const diagnostics = await read("../worker/security-diagnostics.js");
  assert.match(config, /"SECURECHAT_CRYPTO_V2_ENABLED": "false"/);
  assert.match(readme, /SECURECHAT_CRYPTO_V2_ENABLED.{0,20}false/);
  assert.match(status, /SECURECHAT_CRYPTO_V2_ENABLED=false/);
  assert.match(review, /SECURECHAT_CRYPTO_V2_ENABLED="false"/);
  assert.match(deployment, /SECURECHAT_CRYPTO_V2_ENABLED=false/);
  assert.match(diagnostics, /add\(checks,"forward-secrecy","前方秘匿性","critical"/);
});
