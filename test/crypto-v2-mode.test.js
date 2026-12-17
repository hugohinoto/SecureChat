import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { cryptoV2Enabled, cryptoV2Mode, cryptoV2Required } from "../worker/crypto-v2-mode.js";

test("crypto v2 mode defaults to off and legacy flag means required", () => {
  assert.equal(cryptoV2Mode({}), "off");
  assert.equal(cryptoV2Mode({ SECURECHAT_CRYPTO_V2_ENABLED: "false" }), "off");
  assert.equal(cryptoV2Mode({ SECURECHAT_CRYPTO_V2_ENABLED: "true" }), "required");
  assert.equal(cryptoV2Mode({ SECURECHAT_CRYPTO_V2_MODE: "bogus" }), "off");
});

test("optional mode enables the v2 API without requiring it", () => {
  const env = { SECURECHAT_CRYPTO_V2_MODE: "optional" };
  assert.equal(cryptoV2Enabled(env), true);
  assert.equal(cryptoV2Required(env), false);
  assert.equal(cryptoV2Required({ SECURECHAT_CRYPTO_V2_MODE: "required" }), true);
  assert.equal(cryptoV2Enabled({ SECURECHAT_CRYPTO_V2_MODE: "off", SECURECHAT_CRYPTO_V2_ENABLED: "true" }), false);
});

test("v1 sending is rejected only in required mode", async () => {
  const worker = await readFile(new URL("../worker/index.js", import.meta.url), "utf8");
  const route = worker.slice(worker.indexOf('if (sub === "messages" && method === "POST")'));
  assert.match(route, /if \(cryptoV2Required\(env\)\)/);
  assert.doesNotMatch(route, /SECURECHAT_CRYPTO_V2_ENABLED/);
});

test("client does not block v1 sending before the server mode is known", async () => {
  const app = await readFile(new URL("../public/app.js", import.meta.url), "utf8");
  assert.match(app, /cryptoV2Required = false, cryptoV2Mode = "off"/);
  assert.match(app, /cryptoV2Mode === "off" && !force/);
});

test("health mode text follows the rollout mode, not a function reference", async () => {
  const worker = await readFile(new URL("../worker/index.js", import.meta.url), "utf8");
  assert.match(worker, /legacyProtocolReadOnly: cryptoV2Required\(env\)/);
  assert.match(worker, /mode: cryptoV2Required\(env\)/);
  assert.doesNotMatch(worker, /legacyProtocolReadOnly: cryptoV2Enabled,/);
});
