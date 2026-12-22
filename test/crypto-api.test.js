import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  MAX_OTK_CLAIMS_PER_REQUEST,
  MAX_OTK_CLAIMS_PER_TARGET_WINDOW,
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
  assert.deepEqual(await response.json(), { error: "CRYPTO_V2_DISABLED", enabled: false, mode: "off" });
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
    assert.deepEqual(await response.json(), { error: "CRYPTO_V2_DISABLED", enabled: false, mode: "off" });
  }
});


class RevokeTestStatement {
  constructor(db, sql) { this.db=db; this.sql=sql; this.values=[]; }
  bind(...values) { this.values=values; return this; }
  async first() {
    if (this.sql.includes("SELECT revoked_at FROM crypto_devices")) return { revoked_at: null };
    if (this.sql.includes("SELECT device_id, device_keys_json FROM crypto_devices")) {
      return {
        device_id: this.values[1],
        device_keys_json: JSON.stringify({ keys: { ["curve25519:"+this.values[1]]: "curve-key" } })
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

test("device revocation rejects revoking the current device", async () => {
  const db = new RevokeTestDB();
  const response = await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/devices/current-device-01/revoke", {
      method: "POST",
      headers: { "X-SecureChat-Device": "current-device-01" }
    }),
    { DB: db, SECURECHAT_CRYPTO_V2_ENABLED: "true" },
    { id: "user-internal", user_id: "alice_01" },
    { url: new URL("https://securechat.invalid/api/crypto/devices/current-device-01/revoke"), now: 1000 }
  );
  assert.equal(response.status, 409);
  assert.equal((await response.json()).error, "CRYPTO_CANNOT_REVOKE_CURRENT_DEVICE");
  assert.equal(db.batches.length, 0);
});

test("device revocation uses one set-based query to notify every surviving account device", async () => {
  const db = new RevokeTestDB();
  const response = await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/devices/revoked-device-0001/revoke", {
      method: "POST",
      headers: { "X-SecureChat-Device": "current-device-01" }
    }),
    { DB: db, SECURECHAT_CRYPTO_V2_ENABLED: "true" },
    { id: "user-internal", user_id: "alice_01" },
    { url: new URL("https://securechat.invalid/api/crypto/devices/revoked-device-0001/revoke"), now: 1000 }
  );
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), {
    revoked: true,
    deviceId: "revoked-device-0001",
    notifiedDevices: 2,
    notificationQueuedAt: 1000
  });
  assert.equal(db.batches.length, 1);
  const notification = db.statements.find(statement =>
    statement.sql.includes("INSERT OR IGNORE INTO crypto_to_device_inbox")
  );
  assert.ok(notification);
  assert.ok(notification.sql.includes("'org.securechat.device_revoked'"));
  assert.ok(notification.sql.includes("FROM crypto_devices recipient"));
  assert.ok(notification.sql.includes("UNION"));
  assert.equal(notification.values[0], "user-internal");
  assert.equal(notification.values[1], "current-device-01");
  assert.equal(notification.values[2], "@alice_01:securechat.invalid");
  assert.equal(notification.values[3], "revoked-device-0001");
});


test("clients cannot forge the server-only device revocation event", async () => {
  const db = new RevokeTestDB();
  const response = await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/to-device", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SecureChat-Device": "current-device-01"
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
    // The target device has a revoked_at timestamp, so requireDevice's
    // active-device lookup must not return it.
    if (this.sql.includes("SELECT device_id, device_keys_json FROM crypto_devices")) return null;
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
      headers: { "X-SecureChat-Device": "revoked-device-0001" }
    }),
    { DB: db, SECURECHAT_CRYPTO_V2_ENABLED: "true" },
    { id: "user-internal", user_id: "alice_01" },
    { url: new URL("https://securechat.invalid/api/crypto/sync"), now: 2000 }
  );
  assert.equal(response.status, 409);
  assert.equal((await response.json()).error, "CRYPTO_DEVICE_NOT_REGISTERED");
});

test("revocation deletes the offline device inbox and one-time keys before it can resume", async () => {
  const source = readFileSync(new URL("../worker/crypto-api.js", import.meta.url), "utf8");
  const revokeStart = source.indexOf('const revokeDeviceMatch = path.match');
  const revokeEnd = source.indexOf('if (path === "/api/crypto/keys/upload"', revokeStart);
  assert.ok(revokeStart >= 0 && revokeEnd > revokeStart);
  const revokeHandler = source.slice(revokeStart, revokeEnd);
  assert.match(revokeHandler, /DELETE FROM crypto_one_time_keys WHERE user_id=\? AND device_id=\?/);
  assert.match(revokeHandler, /DELETE FROM crypto_to_device_inbox WHERE recipient_user_id=\? AND recipient_device_id=\?/);
  assert.match(revokeHandler, /INSERT OR IGNORE INTO crypto_to_device_inbox/);
  assert.match(revokeHandler, /recipient\.revoked_at IS NULL/);
  assert.match(revokeHandler, /NOT \(recipient\.user_id=\? AND recipient\.device_id=\?\)/);
});

test("a revoked device cannot upload replacement keys under its old device ID", async () => {
  const source = readFileSync(new URL("../worker/crypto-api.js", import.meta.url), "utf8");
  assert.match(source, /if \(device\?\.revoked_at\) return json\(\{ error: "CRYPTO_DEVICE_REVOKED" \}, 409\)/);
});

class AckTestStatement {
  constructor(db, sql) { this.db=db; this.sql=sql; this.values=[]; }
  bind(...values) { this.values=values; return this; }
  async first() {
    if (this.sql.includes("SELECT device_id, device_keys_json FROM crypto_devices")) {
      return { device_id:this.values[1], device_keys_json:"{}" };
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
      headers:{"Content-Type":"application/json","X-SecureChat-Device":"device-00000001"},
      body:JSON.stringify({event_ids:["0123456789abcdef0123456789abcdef"]})
    }),
    {DB:db,SECURECHAT_CRYPTO_V2_ENABLED:"true"},
    {id:"user-internal",user_id:"alice_01"},
    {url:new URL("https://securechat.invalid/api/crypto/sync/ack"),now:1000}
  );
  assert.equal(response.status,200);
  assert.deepEqual(await response.json(),{acknowledged:1});
  assert.ok(db.lastStatement.sql.startsWith("DELETE FROM crypto_to_device_inbox"));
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
    if (this.sql.includes("SELECT device_id, device_keys_json FROM crypto_devices")) {
      return {
        device_id: this.values[1],
        device_keys_json: JSON.stringify({
          keys: { ["curve25519:" + this.values[1]]: "A".repeat(43) }
        })
      };
    }
    if (this.sql.includes("SELECT 1 AS ok FROM verified_contact_pairs")) return { ok: 1 };
    if (this.sql.includes("SELECT protocol_version FROM conversation_crypto_modes")) return { protocol_version: 2 };
    if (this.sql.includes("SELECT 1 AS ready FROM crypto_used_megolm_sessions")) {
      if (!this.db.ledgerAvailable) throw new Error("no such table: crypto_used_megolm_sessions");
      return { ready: 1 };
    }
    if (this.sql.includes("SELECT COUNT(*) AS count FROM crypto_devices")) return { count: 1 };
    return null;
  }
  async all() {
    if (this.sql.includes("SELECT peer.user_id AS peer_id")) return { results: [{ peer_id: "peer-internal" }] };
    return { results: [] };
  }
  async run() {
    return { meta: { changes: 1 } };
  }
}

class ForwardSecrecyTestDB {
  constructor({ ledgerAvailable = true } = {}) {
    this.ledgerAvailable = ledgerAvailable;
    this.sessions = new Map();
    this.messages = [];
  }
  prepare(sql) { return new ForwardSecrecyTestStatement(this, sql); }
  async batch(statements) {
    const [ledger, message] = statements;
    const [conversationId, senderId, deviceId, sessionId, messageId] = ledger.values;
    const key = senderId + ":" + deviceId + ":" + sessionId;
    const inserted = !this.sessions.has(key);
    if (inserted) this.sessions.set(key, { conversationId, messageId });
    const [messageIdFromInsert, , , , , , , , , , sessionIdFromInsert, ledgerMessageId] = message.values;
    const ledgerEntry = this.sessions.get(key);
    const messageInserted = inserted && ledgerEntry?.messageId === ledgerMessageId &&
      sessionIdFromInsert === sessionId && messageIdFromInsert === messageId;
    if (messageInserted) this.messages.push(message.values);
    return [
      { meta: { changes: inserted ? 1 : 0 } },
      { meta: { changes: messageInserted ? 1 : 0 } }
    ];
  }
}

const fsConversationA = "11111111-1111-4111-8111-111111111111";
const fsConversationB = "22222222-2222-4222-8222-222222222222";
const fsDeviceId = "SC_1234567890abcdef1234567890123456";
const fsRequest = (conversationId, sessionId) => new Request(
  "https://securechat.invalid/api/crypto/conversations/" + conversationId + "/messages",
  {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-SecureChat-Device": fsDeviceId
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
  const send = (conversationId, sessionId) => handleCryptoApi(
    fsRequest(conversationId, sessionId),
    fsEnv(db),
    fsSession,
    { url: new URL("https://securechat.invalid/api/crypto/conversations/" + conversationId + "/messages"), now: 5000 }
  );
  const first = await send(fsConversationA, "megolm-session-0001");
  assert.equal(first.status, 201);
  const replay = await send(fsConversationA, "megolm-session-0001");
  assert.equal(replay.status, 409);
  assert.equal((await replay.json()).error, "CRYPTO_MEGOLM_SESSION_REUSED");
  const next = await send(fsConversationA, "megolm-session-0002");
  assert.equal(next.status, 201);
  assert.equal(db.sessions.size, 2);
  assert.equal(db.messages.length, 2);
});

test("Megolm session IDs cannot be reused across conversations by the same device", async () => {
  const db = new ForwardSecrecyTestDB();
  const send = (conversationId, sessionId) => handleCryptoApi(
    fsRequest(conversationId, sessionId),
    fsEnv(db),
    fsSession,
    { url: new URL("https://securechat.invalid/api/crypto/conversations/" + conversationId + "/messages"), now: 5000 }
  );
  assert.equal((await send(fsConversationA, "global-session-0001")).status, 201);
  const replay = await send(fsConversationB, "global-session-0001");
  assert.equal(replay.status, 409);
  assert.equal((await replay.json()).error, "CRYPTO_MEGOLM_SESSION_REUSED");
  assert.equal(db.messages.length, 1);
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
    if (this.sql.includes("SELECT device_id, device_keys_json FROM crypto_devices")) {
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

test("to-device key delivery checks recipient revocation atomically at inbox insertion", async () => {
  const db = new ToDeviceRevocationRaceDB();
  const response = await handleCryptoApi(
    new Request("https://securechat.invalid/api/crypto/to-device", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SecureChat-Device": "sender-device-0001"
      },
      body: JSON.stringify({
        event_type: "m.room.encrypted",
        transaction_id: "room-key-delivery-0001",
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

// --- OTK claim amplification limits (audit S-M3) ---
class ClaimTestDB {
  constructor() { this.claimed = 0; }
  prepare(sql) {
    const db = this;
    return {
      bind(...values) { this.values = values; return this; },
      async first() {
        if (sql.includes("SELECT device_id, device_keys_json FROM crypto_devices")) {
          return { device_id: this.values[1], device_keys_json: "{}" };
        }
        if (sql.includes("SELECT id FROM users WHERE user_id=?")) {
          return { id: this.values[0] + "-internal" };
        }
        if (sql.includes("FROM verified_contact_pairs")) return { ok: 1 };
        if (sql.includes("SELECT 1 AS ok FROM crypto_devices")) {
          return String(this.values[1]).startsWith("missing") ? null : { ok: 1 };
        }
        if (sql.includes("UPDATE crypto_one_time_keys") && sql.includes("is_fallback=0")) {
          db.claimed++;
          return { key_id: "signed_curve25519:KEY" + db.claimed, key_json: JSON.stringify({ key: "x" }) };
        }
        return null;
      },
      async run() { return { meta: { changes: 1 } }; }
    };
  }
}
function claimRequest(oneTimeKeys) {
  return new Request("https://securechat.invalid/api/crypto/keys/claim", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-SecureChat-Device": "alice-device-0001" },
    body: JSON.stringify({ one_time_keys: oneTimeKeys })
  });
}
async function runClaim(db, oneTimeKeys, checkRateLimit) {
  return handleCryptoApi(claimRequest(oneTimeKeys),
    { DB: db, SECURECHAT_CRYPTO_V2_ENABLED: "true" },
    { id: "alice_01-internal", user_id: "alice_01" },
    { url: new URL("https://securechat.invalid/api/crypto/keys/claim"), now: 1000, checkRateLimit });
}
const deviceMap = (prefix, count) => Object.fromEntries(
  Array.from({ length: count }, (_, i) => [prefix + String(i).padStart(4, "0"), "signed_curve25519"]));

test("OTK claim rejects more than the per-request cap without consuming keys (S-M3)", async () => {
  const db = new ClaimTestDB();
  const charges = [];
  const res = await runClaim(db,
    { "@bob_01:securechat.invalid": deviceMap("bob-device-", MAX_OTK_CLAIMS_PER_REQUEST + 1) },
    async (...args) => { charges.push(args); return true; });
  assert.equal(res.status, 413);
  assert.equal((await res.json()).error, "CRYPTO_KEYS_CLAIM_LIMIT");
  assert.equal(db.claimed, 0);
  assert.equal(charges.length, 0);
});

test("OTK claim allows a full group distribution and charges each target by device count (S-M3)", async () => {
  const db = new ClaimTestDB();
  const charges = [];
  const oneTimeKeys = {};
  for (let peer = 0; peer < 9; peer++) {
    oneTimeKeys["@peer_0" + peer + ":securechat.invalid"] = deviceMap("peer-device-", 10);
  }
  const res = await runClaim(db, oneTimeKeys,
    async (_env, _request, action, max, subject, options) => {
      charges.push({ action, max, subject, options });
      return true;
    });
  assert.equal(res.status, 200);
  assert.equal(db.claimed, 90);
  assert.equal(charges.length, 9);
  for (const charge of charges) {
    assert.equal(charge.action, "crypto-otk-claim-target");
    assert.equal(charge.max, MAX_OTK_CLAIMS_PER_TARGET_WINDOW);
    assert.deepEqual(charge.options, { subjectOnly: true, cost: 10 });
  }
});

test("OTK claim stops when the per-target aggregate budget is exhausted (S-M3)", async () => {
  const db = new ClaimTestDB();
  const res = await runClaim(db,
    { "@bob_01:securechat.invalid": deviceMap("bob-device-", 10) },
    async () => false);
  assert.equal(res.status, 429);
  assert.equal(db.claimed, 0);
});

test("OTK claim of own devices is exempt from the target budget; nonexistent devices are not charged (S-M3)", async () => {
  const db = new ClaimTestDB();
  const charges = [];
  const res = await runClaim(db, {
    "@alice_01:securechat.invalid": deviceMap("alice-device-", 3),
    "@bob_01:securechat.invalid": { "bob-device-0001": "signed_curve25519", ...deviceMap("missing-device-", 5) }
  }, async (_env, _request, _action, _max, subject, options) => {
    charges.push({ subject, options });
    return true;
  });
  assert.equal(res.status, 200);
  assert.deepEqual(charges, [{ subject: "bob_01-internal", options: { subjectOnly: true, cost: 1 } }]);
});

test("OTK claim fails closed for other users when no rate limiter is wired (S-M3)", async () => {
  const db = new ClaimTestDB();
  const res = await runClaim(db,
    { "@bob_01:securechat.invalid": deviceMap("bob-device-", 1) }, undefined);
  assert.equal(res.status, 503);
  assert.equal(db.claimed, 0);
});
