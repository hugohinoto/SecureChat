import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  deviceAuthorizationMessage,
  handleCryptoApi,
  matrixUserId,
  parseMatrixUserId
} from "../worker/crypto-api.js";

test("device authorization domain separates user, device, and both public identity keys", () => {
  const message = new TextDecoder().decode(
    deviceAuthorizationMessage("alice_01", "SC_12345678", "curve-key", "sign-key")
  );
  assert.equal(
    message,
    "SecureChat device authorization:v2\n@alice_01:securechat.invalid\nSC_12345678\ncurve-key\nsign-key"
  );
});

test("Matrix user IDs are canonical and reject foreign server names", () => {
  assert.equal(matrixUserId("alice_01"), "@alice_01:securechat.invalid");
  assert.equal(parseMatrixUserId("@alice_01:securechat.invalid"), "alice_01");
  assert.equal(parseMatrixUserId("@alice:example.org"), null);
  assert.equal(parseMatrixUserId("alice_01"), null);
});

test("crypto v2 routes fail closed when the explicit Worker feature flag is absent", async () => {
  const response = await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/status"),
    { DB: {} },
    { id: "user-id", user_id: "alice_01" },
    { url: new URL("https://securechat.invalid/api/crypto/status"), now: 1000 }
  );
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { error: "CRYPTO_V2_DISABLED", enabled: false });
});

test("crypto v2 routes fail closed unless the feature flag is exactly true", async () => {
  for (const flag of [undefined, "false", "True", "1"]) {
    const response = await handleCryptoApi(
      new Request("https://securechat.invalid/api/crypto/status"),
      { DB: {}, SECURECHAT_CRYPTO_V2_ENABLED: flag },
      { id: "user-id", user_id: "alice_01" },
      { url: new URL("https://securechat.invalid/api/crypto/status"), now: 1000 }
    );
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { error: "CRYPTO_V2_DISABLED", enabled: false });
  }
});


class RevokeTestStatement {
  constructor(db, sql) { this.db=db; this.sql=sql; this.values=[]; }
  bind(...values) { this.values=values; return this; }
  async first() {
    if (this.sql.includes("FROM crypto_schema_versions")) return { version: 26 };
    if (this.sql.includes("SELECT revoked_at FROM crypto_devices")) return { revoked_at: null };
    if (this.sql.includes("SELECT device_id, device_keys_json, approved_at, device_auth_token_hash FROM crypto_devices")) {
      return {
        device_id: this.values[1],
        device_keys_json: JSON.stringify({ keys: { ["curve25519:"+this.values[1]]: "curve-key" } }),
        approved_at: 1,
        device_auth_token_hash: TEST_DEVICE_TOKEN_HASH
      };
    }
    return null;
  }
  async all() {
    if (this.sql.includes("SELECT mine.conversation_id")) {
      return { results: [{ conversation_id: "11111111-1111-4111-8111-111111111111", peer_user_id: "peer_01" }] };
    }
    if (this.sql.includes("SELECT user_id, device_id FROM crypto_devices")) {
      return { results: [
        { user_id: "user-internal", device_id: "current-device-01" },
        { user_id: "peer-internal", device_id: "peer-device-0001" }
      ] };
    }
    return { results: [] };
  }
  async run() {
    this.db.statements.push({ sql: this.sql, values: this.values });
    return { meta: { changes: this.sql.includes("INSERT OR IGNORE INTO crypto_to_device_inbox") ? 2 : 1 } };
  }
}

class RevokeTestDB {
  constructor() { this.statements=[]; this.batches=[]; }
  prepare(sql) { return new RevokeTestStatement(this, sql); }
  async batch(statements) {
    this.batches.push(statements);
    return statements.map(() => ({ meta: { changes: 1 } }));
  }
}

test("V2 API fails closed until the complete crypto migration marker is present", async () => {
  const db={prepare(sql){return {bind(){return this;},async first(){return null;}};}};
  const response=await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/status"),
    {DB:db,SECURECHAT_CRYPTO_V2_ENABLED:"true"},
    {id:"user-internal",user_id:"alice_01"},
    {url:new URL("https://securechat.invalid/api/crypto/status"),now:1000}
  );
  assert.equal(response.status,503);
  assert.equal((await response.json()).error,"CRYPTO_V2_SCHEMA_NOT_READY");
});

test("device revocation rejects revoking the current device", async () => {
  const db = new RevokeTestDB();
  const response = await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/devices/current-device-01/revoke", {
      method: "POST",
      headers: { "X-SecureChat-Device": "current-device-01", "X-SecureChat-Device-Token": TEST_DEVICE_TOKEN }
    }),
    { DB: db, SECURECHAT_CRYPTO_V2_ENABLED: "true" },
    { id: "user-internal", user_id: "alice_01" },
    { url: new URL("https://securechat.invalid/api/crypto/devices/current-device-01/revoke"), now: 1000 }
  );
  assert.equal(response.status, 409);
  assert.equal((await response.json()).error, "CRYPTO_CANNOT_REVOKE_CURRENT_DEVICE");
  assert.equal(db.batches.length, 0);
});

test("device revocation atomically advances conversation epochs and removes the fan-out queue", async () => {
  const db = new RevokeTestDB();
  const response = await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/devices/revoked-device-0001/revoke", {
      method: "POST",
      headers: { "X-SecureChat-Device": "current-device-01", "X-SecureChat-Device-Token": TEST_DEVICE_TOKEN }
    }),
    { DB: db, SECURECHAT_CRYPTO_V2_ENABLED: "true" },
    { id: "user-internal", user_id: "alice_01" },
    { url: new URL("https://securechat.invalid/api/crypto/devices/revoked-device-0001/revoke"), now: 1000 }
  );
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), {
    revoked: true,
    deviceId: "revoked-device-0001",
    epochsAdvanced: 2
  });
  assert.equal(db.batches.length, 1);
  const statements = db.batches[0];
  assert.equal(statements.length, 6);
  assert.match(statements[0].sql, /UPDATE crypto_devices SET revoked_at=/);
  assert.match(statements[0].sql, /revocation_token=/);
  for (const statement of statements.slice(1)) assert.match(statement.sql, /revocation_token=\?/);
  assert.match(statements[1].sql, /DELETE FROM crypto_one_time_keys/);
  assert.match(statements[2].sql, /DELETE FROM crypto_to_device_inbox/);
  assert.match(statements[3].sql, /UPDATE crypto_conversation_epochs SET epoch=epoch\+1/);
  assert.match(statements[4].sql, /INSERT OR IGNORE INTO crypto_conversation_epochs/);
  assert.match(statements[5].sql, /DELETE FROM crypto_megolm_sessions/);
  assert.equal(statements.some(statement => statement.sql.includes("org.securechat.device_revoked")), false);
});


test("clients cannot forge the server-only device revocation event", async () => {
  const db = new RevokeTestDB();
  const response = await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/to-device", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SecureChat-Device": "current-device-01", "X-SecureChat-Device-Token": TEST_DEVICE_TOKEN
      },
      body: JSON.stringify({
        event_type: "org.securechat.device_revoked",
        transaction_id: "attacker-generated-event-01",
        messages: { "@peer_01:securechat.invalid": { "peer-device-0001": { conversation_id: "11111111-1111-4111-8111-111111111111" } } }
      })
    }),
    { DB: db, SECURECHAT_CRYPTO_V2_ENABLED: "true" },
    { id: "user-internal", user_id: "alice_01" },
    { url: new URL("https://securechat.invalid/api/crypto/to-device"), now: 1000 }
  );
  assert.equal(response.status, 400);
  assert.equal((await response.json()).error, "CRYPTO_TO_DEVICE_INVALID");
  assert.equal(db.batches.length, 0);
});


class RevokedDeviceGateStatement {
  constructor(sql) { this.sql = sql; this.values = []; }
  bind(...values) { this.values = values; return this; }
  async first() {
    if (this.sql.includes("FROM crypto_schema_versions")) return { version: 26 };
    // The target device has a revoked_at timestamp, so requireDevice's
    // active-device lookup must not return it.
    if (this.sql.includes("SELECT device_id, device_keys_json, approved_at, device_auth_token_hash FROM crypto_devices")) return null;
    return null;
  }
  async run() { return { meta: { changes: 0 } }; }
}
class RevokedDeviceGateDB {
  prepare(sql) { return new RevokedDeviceGateStatement(sql); }
}

test("a revoked device cannot resume inbox sync after being offline", async () => {
  const db = new RevokedDeviceGateDB();
  const response = await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/sync", {
      method: "GET",
      headers: { "X-SecureChat-Device": "revoked-device-0001", "X-SecureChat-Device-Token": TEST_DEVICE_TOKEN }
    }),
    { DB: db, SECURECHAT_CRYPTO_V2_ENABLED: "true" },
    { id: "user-internal", user_id: "alice_01" },
    { url: new URL("https://securechat.invalid/api/crypto/sync"), now: 2000 }
  );
  assert.equal(response.status, 409);
  assert.equal((await response.json()).error, "CRYPTO_DEVICE_NOT_REGISTERED");
});

test("revocation cleanup and epoch advancement are in the same transaction", () => {
  const source = readFileSync(new URL("../worker/crypto-api.js", import.meta.url), "utf8");
  const revokeStart = source.indexOf('const revokeDeviceMatch = path.match');
  const revokeEnd = source.indexOf('if (path === "/api/crypto/keys/upload"', revokeStart);
  assert.ok(revokeStart >= 0 && revokeEnd > revokeStart);
  const revokeHandler = source.slice(revokeStart, revokeEnd);
  assert.match(revokeHandler, /await env\.DB\.batch\(\[/);
  assert.match(revokeHandler, /DELETE FROM crypto_one_time_keys/);
  assert.match(revokeHandler, /DELETE FROM crypto_to_device_inbox/);
  assert.match(revokeHandler, /UPDATE crypto_conversation_epochs SET epoch=epoch\\+1/);
  assert.match(revokeHandler, /INSERT OR IGNORE INTO crypto_conversation_epochs/);
  assert.doesNotMatch(revokeHandler, /org\.securechat\.device_revoked/);
});

test("a revoked device cannot upload replacement keys under its old device ID", async () => {
  const source = readFileSync(new URL("../worker/crypto-api.js", import.meta.url), "utf8");
  assert.match(source, /if \(device\?\.revoked_at\) return json\(\{ error: "CRYPTO_DEVICE_REVOKED" \}, 409\)/);
});

class AckTestStatement {
  constructor(db, sql) { this.db=db; this.sql=sql; this.values=[]; }
  bind(...values) { this.values=values; return this; }
  async first() {
    if (this.sql.includes("FROM crypto_schema_versions")) return { version: 26 };
    if (this.sql.includes("SELECT device_id, device_keys_json, approved_at, device_auth_token_hash FROM crypto_devices")) {
      return { device_id:this.values[1], device_keys_json:"{}", approved_at:1, device_auth_token_hash:TEST_DEVICE_TOKEN_HASH };
    }
    return null;
  }
  async run() {
    this.db.lastStatement={sql:this.sql,values:this.values};
    return {meta:{changes:this.sql.startsWith("DELETE FROM crypto_to_device_inbox")?1:0}};
  }
}
class AckTestDB {
  prepare(sql) { return new AckTestStatement(this,sql); }
}
test("inbox acknowledgement accepts compact 32-hex server-generated event IDs", async () => {
  const db=new AckTestDB();
  const response=await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/sync/ack",{
      method:"POST",
      headers:{"Content-Type":"application/json","X-SecureChat-Device":"device-00000001", "X-SecureChat-Device-Token": TEST_DEVICE_TOKEN},
      body:JSON.stringify({event_ids:["0123456789abcdef0123456789abcdef"]})
    }),
    {DB:db,SECURECHAT_CRYPTO_V2_ENABLED:"true"},
    {id:"user-internal",user_id:"alice_01"},
    {url:new URL("https://securechat.invalid/api/crypto/sync/ack"),now:1000}
  );
  assert.equal(response.status,200);
  assert.deepEqual(await response.json(),{acknowledged:1});
  assert.ok(db.lastStatement.sql.startsWith("DELETE FROM crypto_to_device_inbox"));
  assert.deepEqual(db.lastStatement.values.slice(0, 2), ["user-internal", "device-00000001"]);
  assert.deepEqual(db.lastStatement.values.slice(2), ["0123456789abcdef0123456789abcdef"],
    "ACK deletion must be scoped to the authenticated recipient account, device, and submitted event IDs");
});

test("Megolm envelopes accept standard base64 session identifiers", () => {
  const source = readFileSync(new URL("../worker/crypto-api.js", import.meta.url), "utf8");
  assert.ok(source.includes("A-Za-z0-9+/_-"));
});


test("keys-query adapter returns the full Matrix response envelope", () => {
  const source = readFileSync(new URL("../worker/crypto-api.js", import.meta.url), "utf8");
  assert.ok(source.includes("master_keys: {}, self_signing_keys: {}, user_signing_keys: {}"));
  assert.ok(source.includes("device_authorizations: deviceAuthorizations"));
});


class ForwardSecrecyTestStatement {
  constructor(db, sql) { this.db = db; this.sql = sql; this.values = []; }
  bind(...values) { this.values = values; return this; }
  async first() {
    if (this.sql.includes("FROM crypto_schema_versions")) return { version: 26 };
    if (this.sql.includes("SELECT device_id, device_keys_json, approved_at, device_auth_token_hash FROM crypto_devices")) {
      return { device_id: this.values[1], device_keys_json: JSON.stringify({ keys: { ["curve25519:" + this.values[1]]: "A".repeat(43) } }), approved_at:1, device_auth_token_hash:TEST_DEVICE_TOKEN_HASH };
    }
    if (this.sql.includes("SELECT id FROM users WHERE user_id=?")) return { id: "peer-internal" };
    if (this.sql.includes("SELECT 1 AS ok FROM verified_contact_pairs")) return { ok: 1 };
    if (this.sql.includes("SELECT protocol_version FROM conversation_crypto_modes")) return { protocol_version: 2 };
    if (this.sql.includes("SELECT s.epoch, e.epoch AS current_epoch FROM crypto_megolm_sessions")) {
      const [conversationId, userId, deviceId, sessionId] = this.values;
      const row = this.db.registeredSessions.get([conversationId, userId, deviceId, sessionId].join(":"));
      return row ? { epoch: row.epoch, current_epoch: this.db.epochs.get(conversationId) || 1 } : null;
    }
    if (this.sql.includes("FROM crypto_used_megolm_sessions")) {
      if (!this.db.ledgerAvailable) throw new Error("no such table: crypto_used_megolm_sessions");
      return { ready: 1 };
    }
    if (this.sql.includes("SELECT COUNT(*) AS count FROM crypto_devices")) return { count: 1 };
    return null;
  }
  async all() {
    if (this.sql.includes("FROM conversation_members mine JOIN conversation_members peer")) return { results: [{ peer_id: "peer-internal" }] };
    return { results: [] };
  }
  async run() {
    if (this.sql.includes("INSERT OR IGNORE INTO crypto_conversation_epochs")) {
      const [conversationId] = this.values;
      if (!this.db.epochs.has(conversationId)) this.db.epochs.set(conversationId, 1);
      return { meta: { changes: 1 } };
    }
    if (this.sql.includes("INSERT OR IGNORE INTO crypto_megolm_sessions")) {
      const [conversationId, userId, deviceId, sessionId] = this.values;
      const expectedEpoch = this.values[6];
      const currentEpoch = this.db.epochs.get(conversationId) || 1;
      const key = [conversationId, userId, deviceId, sessionId].join(":");
      if (Number(expectedEpoch) !== Number(currentEpoch)) return { meta: { changes: 0 } };
      if (!this.db.registeredSessions.has(key)) this.db.registeredSessions.set(key, { epoch: currentEpoch });
      return { meta: { changes: 1 } };
    }
    return { meta: { changes: 1 } };
  }
}

class ForwardSecrecyTestDB {
  constructor({ ledgerAvailable = true } = {}) {
    this.ledgerAvailable = ledgerAvailable;
    this.usedSessions = new Map();
    this.registeredSessions = new Map();
    this.epochs = new Map();
    this.messages = [];
    this.inbox = [];
  }
  prepare(sql) { return new ForwardSecrecyTestStatement(this, sql); }
  async batch(statements) {
    if (statements[0]?.sql.includes("INSERT OR IGNORE INTO crypto_to_device_inbox")) {
      const statement = statements[0];
      const values = statement.values;
      const [messageId, recipientId, recipientDeviceId, senderId, senderDeviceId, eventType] = values;
      const conversationId = values[14], sessionId = values[17];
      const registered = this.registeredSessions.get([conversationId, senderId, senderDeviceId, sessionId].join(":"));
      const currentEpoch = this.epochs.get(conversationId) || 1;
      const inserted = !!registered && registered.epoch === currentEpoch;
      if (inserted) this.inbox.push({ messageId, recipientId, recipientDeviceId, eventType });
      return [{ meta: { changes: inserted ? 1 : 0 } }];
    }
    const [ledger, message] = statements;
    const [conversationId, senderId, deviceId, sessionId, messageId] = ledger.values;
    const key = senderId + ":" + deviceId + ":" + sessionId;
    const registered = this.registeredSessions.get([conversationId, senderId, deviceId, sessionId].join(":"));
    const currentEpoch = this.epochs.get(conversationId) || 1;
    const inserted = !!registered && registered.epoch === currentEpoch && !this.usedSessions.has(key);
    if (inserted) this.usedSessions.set(key, { conversationId, messageId });
    const messageInserted = inserted && this.usedSessions.get(key)?.messageId === messageId;
    if (messageInserted) {
      this.messages.push(message.values);
      this.registeredSessions.delete([conversationId, senderId, deviceId, sessionId].join(":"));
    }
    return [
      { meta: { changes: inserted ? 1 : 0 } },
      { meta: { changes: messageInserted ? 1 : 0 } },
      { meta: { changes: messageInserted ? 1 : 0 } }
    ];
  }
}

const fsConversationA = "11111111-1111-4111-8111-111111111111";
const fsConversationB = "22222222-2222-4222-8222-222222222222";
const fsDeviceId = "SC_1234567890abcdef1234567890123456";
const fsRegisterRequest = (conversationId, sessionId, expectedEpoch = 1) => new Request(
  "https://securechat.invalid/api/crypto/conversations/" + conversationId + "/sessions",
  {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-SecureChat-Device": fsDeviceId, "X-SecureChat-Device-Token": TEST_DEVICE_TOKEN },
    body: JSON.stringify({ session_id: sessionId, expected_epoch: expectedEpoch })
  }
);
const fsRequest = (conversationId, sessionId) => new Request(
  "https://securechat.invalid/api/crypto/conversations/" + conversationId + "/messages",
  {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-SecureChat-Device": fsDeviceId, "X-SecureChat-Device-Token": TEST_DEVICE_TOKEN
    },
    body: JSON.stringify({
      encrypted_event: {
        algorithm: "m.megolm.v1.aes-sha2",
        ciphertext: "A".repeat(96),
        session_id: sessionId,
        sender_key: "A".repeat(43),
        device_id: fsDeviceId
      }
    })
  }
);
const fsSession = { id: "alice-internal", user_id: "alice_01" };
const fsEnv = db => ({ DB: db, SECURECHAT_CRYPTO_V2_ENABLED: "true" });

test("server rejects a reused Megolm session ID and accepts the next one-time session", async () => {
  const db = new ForwardSecrecyTestDB();
  const send = async (conversationId, sessionId) => {
    const registered = await handleCryptoApi(
      fsRegisterRequest(conversationId, sessionId), fsEnv(db), fsSession,
      { url: new URL("https://securechat.invalid/api/crypto/conversations/" + conversationId + "/sessions"), now: 5000 }
    );
    assert.equal(registered.status, 200);
    return handleCryptoApi(
      fsRequest(conversationId, sessionId), fsEnv(db), fsSession,
      { url: new URL("https://securechat.invalid/api/crypto/conversations/" + conversationId + "/messages"), now: 5000 }
    );
  };
  const first = await send(fsConversationA, "megolm-session-0001");
  assert.equal(first.status, 201);
  const replay = await send(fsConversationA, "megolm-session-0001");
  assert.equal(replay.status, 409);
  assert.equal((await replay.json()).error, "CRYPTO_MEGOLM_SESSION_STALE_OR_REUSED");
  const next = await send(fsConversationA, "megolm-session-0002");
  assert.equal(next.status, 201);
  assert.equal(db.usedSessions.size, 2);
  assert.equal(db.messages.length, 2);
});

test("Megolm session IDs cannot be reused across conversations by the same device", async () => {
  const db = new ForwardSecrecyTestDB();
  const send = async (conversationId, sessionId) => {
    const registered = await handleCryptoApi(
      fsRegisterRequest(conversationId, sessionId), fsEnv(db), fsSession,
      { url: new URL("https://securechat.invalid/api/crypto/conversations/" + conversationId + "/sessions"), now: 5000 }
    );
    assert.equal(registered.status, 200);
    return handleCryptoApi(
      fsRequest(conversationId, sessionId), fsEnv(db), fsSession,
      { url: new URL("https://securechat.invalid/api/crypto/conversations/" + conversationId + "/messages"), now: 5000 }
    );
  };
  assert.equal((await send(fsConversationA, "global-session-0001")).status, 201);
  const replay = await send(fsConversationB, "global-session-0001");
  assert.equal(replay.status, 409);
  assert.equal((await replay.json()).error, "CRYPTO_MEGOLM_SESSION_STALE_OR_REUSED");
  assert.equal(db.messages.length, 1);
});

test("revoked conversation epochs reject both stale room-key delivery and stale message send", async () => {
  const db = new ForwardSecrecyTestDB();
  const register = await handleCryptoApi(
    fsRegisterRequest(fsConversationA, "epoch-session-0001"),
    fsEnv(db),
    fsSession,
    { url: new URL("https://securechat.invalid/api/crypto/conversations/" + fsConversationA + "/sessions"), now: 5000 }
  );
  assert.equal(register.status, 200);
  db.epochs.set(fsConversationA, 2);

  const keyDelivery = await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/to-device", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-SecureChat-Device": fsDeviceId, "X-SecureChat-Device-Token": TEST_DEVICE_TOKEN },
      body: JSON.stringify({
        event_type: "m.room.encrypted",
        to_device_purpose: "room-key",
        transaction_id: "epoch-key-delivery-0001",
        room_session: { conversation_id: fsConversationA, session_id: "epoch-session-0001" },
        messages: { "@peer_01:securechat.invalid": { "peer-device-0001": { ciphertext: "olm-wrapped-room-key" } } }
      })
    }),
    fsEnv(db),
    fsSession,
    { url: new URL("https://securechat.invalid/api/crypto/to-device"), now: 5001 }
  );
  assert.equal(keyDelivery.status, 409);
  assert.equal((await keyDelivery.json()).error, "CRYPTO_MEGOLM_SESSION_STALE");

  const message = await handleCryptoApi(
    fsRequest(fsConversationA, "epoch-session-0001"),
    fsEnv(db),
    fsSession,
    { url: new URL("https://securechat.invalid/api/crypto/conversations/" + fsConversationA + "/messages"), now: 5002 }
  );
  assert.equal(message.status, 409);
  assert.equal((await message.json()).error, "CRYPTO_MEGOLM_SESSION_STALE_OR_REUSED");
  assert.equal(db.messages.length, 0);
});

test("crypto status refuses to claim forward secrecy when the D1 session ledger is missing", async () => {
  const db = new ForwardSecrecyTestDB({ ledgerAvailable: false });
  const response = await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/status"),
    fsEnv(db),
    fsSession,
    { url: new URL("https://securechat.invalid/api/crypto/status"), now: 5000 }
  );
  assert.equal(response.status, 503);
  const result = await response.json();
  assert.equal(result.forwardSecrecyRequired, true);
  assert.equal(result.forwardSecrecyReady, false);
  assert.equal(result.error, "CRYPTO_FORWARD_SECRECY_STORAGE_UNAVAILABLE");
});

test("crypto status reports forward secrecy ready only after the ledger can be queried", async () => {
  const db = new ForwardSecrecyTestDB();
  const response = await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/status"),
    fsEnv(db),
    fsSession,
    { url: new URL("https://securechat.invalid/api/crypto/status"), now: 5000 }
  );
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(result.forwardSecrecyRequired, true);
  assert.equal(result.forwardSecrecyReady, true);
  assert.equal(result.sessionRotationMessages, 1);
});


class ToDeviceRevocationRaceStatement {
  constructor(db, sql) { this.db=db; this.sql=sql; this.values=[]; }
  bind(...values) { this.values=values; return this; }
  async first() {
    if (this.sql.includes("FROM crypto_schema_versions")) return { version: 26 };
    if (this.sql.includes("SELECT device_id, device_keys_json, approved_at, device_auth_token_hash FROM crypto_devices")) {
      return { device_id: this.values[1], device_keys_json: "{}" };
    }
    if (this.sql.includes("SELECT id FROM users WHERE user_id=?")) return { id: "peer-internal" };
    if (this.sql.includes("SELECT 1 AS ok FROM verified_contact_pairs")) return { ok: 1 };
    return null;
  }
  async run() {
    if (this.sql.includes("INSERT OR IGNORE INTO crypto_to_device_inbox")) {
      this.db.inserts.push({ sql: this.sql, values: this.values });
    }
    return { meta: { changes: 1 } };
  }
}
class ToDeviceRevocationRaceDB {
  constructor() { this.inserts=[]; }
  prepare(sql) { return new ToDeviceRevocationRaceStatement(this, sql); }
  async batch(statements) {
    this.inserts.push(...statements.map(statement => ({ sql: statement.sql, values: statement.values })));
    return statements.map(() => ({ meta: { changes: 1 } }));
  }
}

test("non-room-key to-device delivery checks both sender and recipient revocation at inbox insertion", async () => {
  const db = new ToDeviceRevocationRaceDB();
  const response = await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/to-device", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SecureChat-Device": "sender-device-0001", "X-SecureChat-Device-Token": TEST_DEVICE_TOKEN
      },
      body: JSON.stringify({
        event_type: "m.key.verification.request",
        transaction_id: "verification-delivery-0001",
        messages: {
          "@peer_01:securechat.invalid": {
            "peer-device-0001": { algorithm: "m.olm.v1.curve25519-aes-sha2", ciphertext: "encrypted-room-key" }
          }
        }
      })
    }),
    { DB: db, SECURECHAT_CRYPTO_V2_ENABLED: "true" },
    { id: "sender-internal", user_id: "alice_01" },
    { url: new URL("https://securechat.invalid/api/crypto/to-device"), now: 1000 }
  );
  assert.equal(response.status, 200);
  assert.equal((await response.json()).queued, 1);
  assert.equal(db.inserts.length, 1);
  const insert = db.inserts[0];
  assert.match(insert.sql, /INSERT OR IGNORE INTO crypto_to_device_inbox[\s\S]*SELECT[\s\S]*WHERE EXISTS/);
  assert.match(insert.sql, /crypto_devices WHERE user_id=\? AND device_id=\? AND revoked_at IS NULL/);
  assert.equal(insert.values.at(-2), "peer-internal");
  assert.equal(insert.values.at(-1), "peer-device-0001");
});
