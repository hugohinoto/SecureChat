import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const crypto = readFileSync(new URL("../public/crypto-v2.js", import.meta.url), "utf8");
const app = readFileSync(new URL("../public/app.js", import.meta.url), "utf8");

test("Matrix Crypto WASM initializes from the deployed public asset path", () => {
  assert.match(crypto, /initAsync\(new URL\("\/pkg\/matrix_sdk_crypto_wasm_bg\.wasm", window\.location\.origin\)\)/);
});

test("failed V2 decrypts are retried with a full message and crypto-inbox sync", () => {
  assert.match(app, /let cryptoMessagesNeedRetry = false/);
  assert.match(app, /const shouldFullSync = fullSync \|\| cryptoMessagesNeedRetry/);
  assert.match(app, /const cursor=shouldFullSync\|\|!lastMessageCreatedAt/);
  assert.match(app, /retryV2Messages = true/);
  assert.match(app, /cryptoMessagesNeedRetry = retryV2Messages/);
  assert.match(app, /if\(shouldFullSync\) \{/);
});
