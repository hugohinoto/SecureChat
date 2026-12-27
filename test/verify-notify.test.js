import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import {
  validateVerifyNotice, verifyRateDecision, handleVerifyNotice,
  deliverPendingVerifyNotices, VERIFY_PENDING_TTL_MS
} from "../worker/verify-notify.js";

function fakeStorage() {
  const map = new Map();
  return {
    map,
    async get(key) { return map.get(key); },
    async put(key, value) { map.set(key, value); },
    async delete(key) { map.delete(key); },
    async list({ prefix }) {
      return new Map([...map].filter(([key]) => key.startsWith(prefix)));
    }
  };
}
function deps(storage, { mutual = true, sockets = [] } = {}) {
  return {
    storage,
    now: () => 1_000_000,
    socketsFor: () => sockets,
    isMutualContact: async () => mutual
  };
}

test("only verify:request/done with a valid recipient are accepted", () => {
  assert.deepEqual(validateVerifyNotice({ type: "verify:request", to: "bob_1" }),
    { type: "verify:request", to: "bob_1" });
  assert.equal(validateVerifyNotice({ type: "verify:trust", to: "bob_1" }), null);
  assert.equal(validateVerifyNotice({ type: "verify:done", to: "../bob" }), null);
  assert.equal(validateVerifyNotice({ type: "verify:done", to: "bob_1", from: "mallory" }).from, undefined);
});

test("non-mutual contacts cannot send verification prompts", async () => {
  const storage = fakeStorage();
  const result = await handleVerifyNotice(deps(storage, { mutual: false }),
    "alice", { type: "verify:request", to: "bob_1" });
  assert.equal(result.code, "NOT_MUTUAL_CONTACT");
  assert.equal(storage.map.size, 0);
});

test("notice is relayed with sender from the authenticated socket, never auto-trust data", async () => {
  const storage = fakeStorage();
  const sent = [];
  const socket = { send: (text) => sent.push(JSON.parse(text)) };
  const result = await handleVerifyNotice(deps(storage, { sockets: [socket] }),
    "alice", { type: "verify:done", to: "bob_1", from: "mallory" });
  assert.equal(result.delivered, true);
  assert.equal(sent[0].from, "alice");
  assert.equal(sent[0].type, "verify:done");
  assert.equal("trusted" in sent[0], false);
});

test("offline recipient gets a short-TTL pending prompt, delivered once", async () => {
  const storage = fakeStorage();
  const result = await handleVerifyNotice(deps(storage), "alice",
    { type: "verify:request", to: "bob_1" });
  assert.equal(result.queued, true);
  const pending = storage.map.get("verify-pending:bob_1");
  assert.equal(pending[0].expiresAt, 1_000_000 + VERIFY_PENDING_TTL_MS);
  const sent = [];
  await deliverPendingVerifyNotices(deps(storage), { send: (t) => sent.push(JSON.parse(t)) }, "bob_1");
  assert.equal(sent.length, 1);
  assert.equal(storage.map.has("verify-pending:bob_1"), false);
});

test("rate limits cap prompt spam per sender and per pair", async () => {
  const storage = fakeStorage();
  for (let i = 0; i < 4; i++) {
    const r = await handleVerifyNotice(deps(storage), "alice",
      { type: "verify:request", to: "bob_1" });
    assert.equal(r.code, undefined);
  }
  const blocked = await handleVerifyNotice(deps(storage), "alice",
    { type: "verify:request", to: "bob_1" });
  assert.equal(blocked.code, "RATE_LIMITED");
  assert.equal(verifyRateDecision([1, 2], 3, 2).allowed, false);
});

test("client notice handler only opens the dialog and never pins trust", async () => {
  const app = await readFile(new URL("../public/app.js", import.meta.url), "utf8");
  const handler = app.slice(app.indexOf("function startVerifySocket"),
    app.indexOf("function stopVerifySocket"));
  assert.match(handler, /showSasVerification\(from, null, \{ fromRemote: true \}\)/);
  assert.match(handler, /verifyPromptInFlight\.has\(from\) \|\| !el\.fingerprint\.hidden/);
  assert.match(handler, /finally\(\(\) => verifyPromptInFlight\.delete\(from\)\)/);
  assert.doesNotMatch(handler, /pinVerifiedPeer|verifiedPeerPins\s*=/);
  assert.match(app, /sendVerifyNotice\("verify:done", peerUserId\)/);
  const worker = await readFile(new URL("../worker/index.js", import.meta.url), "utf8");
  assert.match(worker, /url\.pathname === "\/api\/verify\/ws"/);
  assert.match(worker, /handleVerifyNotice\(this\.verifyDeps\(\), attachment\.userId, payload\)/);
});
