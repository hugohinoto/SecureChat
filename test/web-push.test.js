import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const worker = await readFile(new URL("../worker/web-push.js", import.meta.url), "utf8");
const serviceWorker = await readFile(new URL("../public/sw.js", import.meta.url), "utf8");
const migration = await readFile(new URL("../database/d1-migrations/0022_web_push_subscriptions.sql", import.meta.url), "utf8");
const app = await readFile(new URL("../public/app.js", import.meta.url), "utf8");
const apiWorker = await readFile(new URL("../worker/index.js", import.meta.url), "utf8");
const cryptoApi = await readFile(new URL("../worker/crypto-api.js", import.meta.url), "utf8");

test("Web Push subscriptions are scoped to an authenticated user and capped per user", () => {
  assert.match(worker, /WHERE endpoint_hash=\? AND user_id=\?/);
  assert.match(worker, /COUNT\(\*\).*web_push_subscriptions WHERE user_id=\?/s);
  assert.match(worker, />= 10/);
  assert.match(worker, /validPushEndpoint/);
});

test("push payloads contain only generic notification text and a same-origin relative URL", () => {
  assert.match(worker, /新しいメッセージがあります。/);
  assert.doesNotMatch(worker, /message\.body|plaintext|decryptedText/);
  assert.match(serviceWorker, /parsed\.origin === self\.location\.origin/);
  assert.match(serviceWorker, /showNotification/);
});

test("push subscription records are deleted with their owning account", () => {
  assert.match(migration, /REFERENCES users\(id\) ON DELETE CASCADE/);
  assert.match(migration, /idx_web_push_subscriptions_user_active/);
});

test("browser setup uses a service worker and subscribes with the server VAPID key", () => {
  assert.match(app, /navigator\.serviceWorker\.register\("\/sw\.js"/);
  assert.match(app, /pushManager\.subscribe/);
  assert.match(app, /api\("\/api\/push\/subscriptions"/);
  assert.match(app, /notificationConversationHandled/);
  assert.match(app, /location\.hash\.match/);
  assert.doesNotMatch(app, /location\.search|new URLSearchParams/);
});

test("both legacy and V2 successful message writes schedule recipient push delivery", () => {
  assert.match(apiWorker, /sendPushToUser\(env, peerMember\.user_id, id\)/);
  assert.match(cryptoApi, /context\.kind === "group" \? context\.memberIds : \[context\.peerId\]/);
  assert.match(apiWorker, /handlePushApi\(request, env, session/);
});
