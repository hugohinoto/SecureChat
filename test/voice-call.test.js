import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import {
  consumeTurnBudget,
  deliverPendingInvites,
  handleVoiceApi,
  handleVoiceSignal,
  inviteRateDecision,
  turnConfigured,
  validateVoiceSignal,
  voiceEnabledFor,
  voiceMode
} from "../worker/voice-call.js";
import {
  formatCallDuration,
  relayOnlyEnabled,
  voiceIceMessage,
  voiceSdpMessage
} from "../public/voice-call.js";
import { translations } from "../public/i18n.js";

const read = (path) => readFile(new URL(path, import.meta.url), "utf8");
const SDP = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\na=fingerprint:sha-256 AA:BB\r\n";
const SIG = "A".repeat(88);

test("voice flag defaults off and beta is allowlist-only", () => {
  assert.equal(voiceMode({}), "off");
  assert.equal(voiceMode({ SECURECHAT_VOICE_MODE: "yes" }), "off");
  assert.equal(voiceEnabledFor({}, "alice"), false);
  assert.equal(voiceEnabledFor({ SECURECHAT_VOICE_MODE: "on" }, "alice"), true);
  const beta = {
    SECURECHAT_VOICE_MODE: "beta",
    SECURECHAT_VOICE_BETA_USERS: "alice, Bob"
  };
  assert.equal(voiceEnabledFor(beta, "alice"), true);
  assert.equal(voiceEnabledFor(beta, "bob"), true);
  assert.equal(voiceEnabledFor(beta, "carol"), false);
  assert.equal(voiceEnabledFor({ SECURECHAT_VOICE_MODE: "beta" }, "alice"), false);
  const openBeta = {
    SECURECHAT_VOICE_MODE: "beta",
    SECURECHAT_VOICE_BETA_USERS: "*"
  };
  assert.equal(voiceEnabledFor(openBeta, "alice"), true);
  assert.equal(voiceEnabledFor(openBeta, "carol"), true);
  assert.equal(voiceEnabledFor({ ...openBeta, SECURECHAT_VOICE_MODE: "off" }, "alice"), false,
    "off must roll back even an open beta");
});

test("TURN is fail-closed when unconfigured or kill-switched", () => {
  assert.equal(turnConfigured({}), false);
  assert.equal(turnConfigured({ TURN_KEY_ID: "id" }), false);
  const configured = { TURN_KEY_ID: "id", TURN_KEY_API_TOKEN: "secret" };
  assert.equal(turnConfigured(configured), true);
  assert.equal(turnConfigured({ ...configured, SECURECHAT_VOICE_TURN_DISABLED: "1" }), false);
});

test("signal validation rejects malformed and oversized payloads", () => {
  assert.equal(validateVoiceSignal(null), null);
  assert.equal(validateVoiceSignal({ type: "voice:invite", callId: "x" }), null);
  assert.equal(validateVoiceSignal({
    type: "voice:invite", callId: "a".repeat(32), to: "bob",
    sdp: "x".repeat(20000), signature: SIG
  }), null);
  assert.equal(validateVoiceSignal({
    type: "voice:invite", callId: "a".repeat(32), to: "BOB!",
    sdp: SDP, signature: SIG
  }), null);
  const ok = validateVoiceSignal({
    type: "voice:invite", callId: "a".repeat(32), to: "bob",
    sdp: SDP, signature: SIG, from: "mallory"
  });
  assert.equal(ok.to, "bob");
  assert.equal("from" in ok, false, "sender must come from the socket, not the payload");
  assert.equal(validateVoiceSignal({
    type: "voice:ice", callId: "a".repeat(32), candidate: "candidate:1",
    signature: "short"
  }), null);
});

test("invite rate decision enforces the sliding window", () => {
  const now = 1_000_000;
  let decision = inviteRateDecision([], now, 2, 60_000);
  assert.equal(decision.allowed, true);
  decision = inviteRateDecision(decision.timestamps, now + 1000, 2, 60_000);
  assert.equal(decision.allowed, true);
  decision = inviteRateDecision(decision.timestamps, now + 2000, 2, 60_000);
  assert.equal(decision.allowed, false);
  decision = inviteRateDecision(decision.timestamps, now + 61_000, 2, 60_000);
  assert.equal(decision.allowed, true);
});

function fakeStorage() {
  const map = new Map();
  return {
    map,
    async get(key) { return map.get(key); },
    async put(key, value) { map.set(key, value); },
    async delete(key) { map.delete(key); },
    async list({ prefix }) {
      return new Map([...map.entries()].filter(([key]) => key.startsWith(prefix)));
    }
  };
}
function fakeSocket() {
  return {
    sent: [],
    send(data) { this.sent.push(JSON.parse(data)); }
  };
}
function fakeDeps(storage, sockets, overrides = {}) {
  return {
    storage,
    now: () => 1_000_000,
    socketsFor: (userId) => sockets[userId] || [],
    isMutualContact: async () => true,
    notifyIncomingCall: async () => {},
    ...overrides
  };
}
const invite = (callId = "a".repeat(32)) => ({
  type: "voice:invite", callId, to: "bob", sdp: SDP, signature: SIG
});

test("invite rings the callee, answer relays, end clears state", async () => {
  const storage = fakeStorage();
  const alice = fakeSocket(), bob = fakeSocket();
  const deps = fakeDeps(storage, { alice: [alice], bob: [bob] });
  await handleVoiceSignal(deps, alice, "alice", invite());
  assert.equal(bob.sent[0].type, "voice:incoming");
  assert.equal(bob.sent[0].from, "alice");
  assert.equal(alice.sent[0].type, "voice:ringing");

  await handleVoiceSignal(deps, bob, "bob", {
    type: "voice:answer", callId: "a".repeat(32), sdp: SDP, signature: SIG
  });
  assert.equal(alice.sent.at(-1).type, "voice:answer");
  const stored = [...storage.map.values()].find((v) => v?.state === "active");
  assert.ok(stored);
  assert.equal(stored.sdp, undefined, "offer SDP must be dropped after answer");

  await handleVoiceSignal(deps, alice, "alice", {
    type: "voice:end", callId: "a".repeat(32)
  });
  assert.equal(bob.sent.at(-1).type, "voice:end");
  assert.equal([...storage.map.keys()].some((k) => k.startsWith("voice-call:")), false,
    "no call record may remain after the call ends");
});

test("non-contacts cannot invite and busy peers are rejected", async () => {
  const storage = fakeStorage();
  const alice = fakeSocket(), bob = fakeSocket(), carol = fakeSocket();
  const deps = fakeDeps(storage, { alice: [alice], bob: [bob], carol: [carol] },
    { isMutualContact: async (a, b) => !(a === "carol" && b === "bob") });
  await handleVoiceSignal(deps, carol, "carol", invite("c".repeat(32)));
  assert.equal(carol.sent[0].code, "CONTACT_REQUIRED");
  assert.equal(bob.sent.length, 0);

  await handleVoiceSignal(deps, alice, "alice", invite());
  await handleVoiceSignal(deps, carol, "carol", {
    ...invite("d".repeat(32)), to: "alice"
  });
  assert.equal(carol.sent.at(-1).code, "BUSY");
});

test("only participants can answer or end a call", async () => {
  const storage = fakeStorage();
  const alice = fakeSocket(), bob = fakeSocket(), mallory = fakeSocket();
  const deps = fakeDeps(storage, { alice: [alice], bob: [bob], mallory: [mallory] });
  await handleVoiceSignal(deps, alice, "alice", invite());
  await handleVoiceSignal(deps, mallory, "mallory", {
    type: "voice:answer", callId: "a".repeat(32), sdp: SDP, signature: SIG
  });
  assert.equal(mallory.sent[0].code, "NOT_PARTICIPANT");
  await handleVoiceSignal(deps, alice, "alice", {
    type: "voice:answer", callId: "a".repeat(32), sdp: SDP, signature: SIG
  });
  assert.equal(alice.sent.at(-1).code, "INVALID_STATE");
});

test("offline callee gets a push and the invite on connect", async () => {
  const storage = fakeStorage();
  const alice = fakeSocket();
  let pushed = null;
  const deps = fakeDeps(storage, { alice: [alice] }, {
    notifyIncomingCall: async (userId, callId) => { pushed = { userId, callId }; }
  });
  await handleVoiceSignal(deps, alice, "alice", invite());
  assert.deepEqual(pushed, { userId: "bob", callId: "a".repeat(32) });

  const bob = fakeSocket();
  await deliverPendingInvites(deps, bob, "bob");
  assert.equal(bob.sent[0].type, "voice:incoming");
  assert.equal(bob.sent[0].sdp, SDP);
});

test("invite spam is rate limited per pair", async () => {
  const storage = fakeStorage();
  const alice = fakeSocket(), bob = fakeSocket();
  const deps = fakeDeps(storage, { alice: [alice], bob: [bob] });
  for (let i = 0; i < 4; i += 1) {
    const callId = String(i).padStart(32, "a");
    await handleVoiceSignal(deps, alice, "alice", invite(callId));
    await handleVoiceSignal(deps, alice, "alice", { type: "voice:cancel", callId });
  }
  await handleVoiceSignal(deps, alice, "alice", invite("z".repeat(32)));
  assert.equal(alice.sent.at(-1).code, "RATE_LIMITED");
});

test("TURN budget caps monthly credential issuance", async () => {
  const storage = fakeStorage();
  const now = Date.UTC(2026, 11, 25);
  assert.equal((await consumeTurnBudget(storage, 2, now)).allowed, true);
  assert.equal((await consumeTurnBudget(storage, 2, now)).allowed, true);
  assert.equal((await consumeTurnBudget(storage, 2, now)).allowed, false);
});

test("ICE API is disabled with the flag off and STUN-only without TURN", async () => {
  const session = { id: 1, user_id: "alice" };
  const deps = { checkRateLimit: async () => true };
  const request = new Request("https://example.test/api/voice/ice-servers", { method: "POST" });
  const url = new URL(request.url);

  const off = await handleVoiceApi(request, {}, session, { url, ...deps });
  assert.equal(off.status, 404);

  const on = await handleVoiceApi(request,
    { SECURECHAT_VOICE_MODE: "on" }, session, { url, ...deps });
  const data = await on.json();
  assert.equal(data.turn, false);
  assert.match(JSON.stringify(data.iceServers), /stun:stun\.cloudflare\.com/);
});

test("SDP and ICE signatures verify against the pinned key and fail on tamper", async () => {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const publicRaw = Buffer.from(
    await crypto.subtle.exportKey("raw", pair.publicKey)).toString("base64");
  const message = await voiceSdpMessage("a".repeat(32), "alice", "bob", "offer", SDP);
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, pair.privateKey, message);
  const verifyKey = await crypto.subtle.importKey(
    "raw", Buffer.from(publicRaw, "base64"),
    { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  assert.equal(await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" }, verifyKey, signature, message), true);
  const tampered = await voiceSdpMessage(
    "a".repeat(32), "alice", "bob", "offer", SDP.replace("AA:BB", "CC:DD"));
  assert.equal(await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" }, verifyKey, signature, tampered), false);
  const iceA = await voiceIceMessage("a".repeat(32), "alice", "bob", "candidate:1");
  const iceB = await voiceIceMessage("a".repeat(32), "alice", "carol", "candidate:1");
  assert.notDeepEqual(iceA, iceB);
});

test("client helpers: duration format and relay-only setting", () => {
  assert.equal(formatCallDuration(0), "0:00");
  assert.equal(formatCallDuration(65_000), "1:05");
  assert.equal(formatCallDuration(3_600_000), "60:00");
  assert.equal(relayOnlyEnabled({ getItem: () => "1" }), true);
  assert.equal(relayOnlyEnabled({ getItem: () => null }), false);
});

test("voice strings exist in every locale", () => {
  const jaKeys = Object.keys(translations.ja).filter((key) => key.startsWith("voice."));
  assert.ok(jaKeys.length >= 25);
  for (const locale of ["en", "zh", "ko", "es"]) {
    for (const key of jaKeys) {
      assert.equal(typeof translations[locale][key], "string", `${locale} missing ${key}`);
      assert.notEqual(translations[locale][key], translations.ja[key],
        `${locale} ${key} must be translated`);
    }
  }
});

test("worker wiring keeps voice behind the flag and microphone same-origin", async () => {
  const worker = await read("../worker/index.js");
  assert.match(worker, /"Permissions-Policy", "camera=\(self\), microphone=\(self\), geolocation=\(\)"/);
  assert.match(worker, /url\.pathname === "\/api\/voice\/ws"/);
  assert.match(worker, /voiceEnabledFor\(env, voiceSession\.user_id\)/);
  assert.match(worker, /idFromName\("voice-signaling"\)/);
  const config = JSON.parse(await read("../wrangler.jsonc"));
  assert.equal(config.vars.SECURECHAT_VOICE_MODE, "beta",
    "voice is offered to all users as a beta trial");
  assert.equal(config.vars.SECURECHAT_VOICE_BETA_USERS, "*",
    "beta wildcard opens the trial to every user; off rolls it back");
  const client = await read("../public/voice-call.js");
  assert.match(client, /verifiedPeerSigningKey/);
  assert.match(client, /iceTransportPolicy: relayOnly \? "relay" : "all"/);
});
