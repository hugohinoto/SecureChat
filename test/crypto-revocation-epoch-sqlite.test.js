import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";

import { deviceAuthTokenMessage, deviceAuthorizationMessage, handleCryptoApi } from "../worker/crypto-api.js";

const testDeviceToken = deviceId => createHash("sha256").update("sqlite-test-device-token:" + deviceId).digest("base64url");
const testDeviceTokenHash = deviceId => createHash("sha256").update(testDeviceToken(deviceId)).digest("hex");

class SQLiteD1Statement {
  constructor(db, sql) { this.db = db; this.sql = sql; this.values = []; }
  bind(...values) { this.values = values; return this; }
  firstDirect() { return this.db.sqlite.prepare(this.sql).get(...this.values) ?? null; }
  allDirect() { return { results: this.db.sqlite.prepare(this.sql).all(...this.values) }; }
  runDirect() {
    const result = this.db.sqlite.prepare(this.sql).run(...this.values);
    return { meta: { changes: Number(result.changes || 0), last_row_id: Number(result.lastInsertRowid || 0) } };
  }
  async first() { return this.db.locked(() => this.firstDirect()); }
  async all() { return this.db.locked(() => this.allDirect()); }
  async run() { return this.db.locked(() => this.runDirect()); }
}

class SQLiteD1 {
  constructor(sqlite) { this.sqlite = sqlite; this.tail = Promise.resolve(); }
  prepare(sql) { return new SQLiteD1Statement(this, sql); }
  async locked(callback) {
    const previous = this.tail;
    let release;
    this.tail = new Promise(resolve => { release = resolve; });
    await previous;
    try { return await callback(); }
    finally { release(); }
  }
  async batch(statements) {
    return this.locked(() => {
      this.sqlite.exec("BEGIN IMMEDIATE");
      try {
        const results = statements.map(statement => statement.runDirect());
        this.sqlite.exec("COMMIT");
        return results;
      } catch (error) {
        this.sqlite.exec("ROLLBACK");
        throw error;
      }
    });
  }
}

function makeDatabase({ seedLegacySessionIds = false } = {}) {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec(`
    PRAGMA foreign_keys = ON;
    CREATE TABLE users (id TEXT PRIMARY KEY, user_id TEXT UNIQUE NOT NULL);
    CREATE TABLE conversations (id TEXT PRIMARY KEY);
    CREATE TABLE conversation_members (conversation_id TEXT NOT NULL, user_id TEXT NOT NULL);
    CREATE TABLE verified_contact_pairs (user_a_id TEXT NOT NULL, user_b_id TEXT NOT NULL);
    CREATE TABLE crypto_devices (
      user_id TEXT NOT NULL, device_id TEXT NOT NULL, device_keys_json TEXT NOT NULL,
      account_authorization_signature TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
      last_seen_at INTEGER NOT NULL, revoked_at INTEGER, PRIMARY KEY(user_id, device_id)
    );
    CREATE TABLE crypto_one_time_keys (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL, device_id TEXT NOT NULL, key_id TEXT NOT NULL,
      algorithm TEXT NOT NULL, key_json TEXT NOT NULL, is_fallback INTEGER NOT NULL,
      created_at INTEGER NOT NULL, claimed_at INTEGER, claimed_by_user_id TEXT, claimed_by_device_id TEXT,
      UNIQUE (user_id, device_id, key_id)
    );
    CREATE TABLE crypto_to_device_inbox (
      id TEXT PRIMARY KEY, recipient_user_id TEXT NOT NULL, recipient_device_id TEXT NOT NULL,
      sender_user_id TEXT NOT NULL, sender_device_id TEXT NOT NULL, event_type TEXT NOT NULL,
      content_json TEXT NOT NULL, transaction_id TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
    );
    CREATE TABLE conversation_crypto_modes (conversation_id TEXT PRIMARY KEY, protocol_version INTEGER NOT NULL, enabled_by_user_id TEXT, enabled_at INTEGER);
    CREATE TABLE encrypted_messages (
      id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL, sender_user_id TEXT NOT NULL,
      ciphertext TEXT NOT NULL, nonce TEXT NOT NULL, algorithm TEXT NOT NULL, created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL, protocol_version INTEGER NOT NULL, sender_device_id TEXT NOT NULL
    );
    CREATE TABLE user_keys (user_id TEXT PRIMARY KEY, identity_signing_public_key TEXT NOT NULL);
    CREATE TABLE crypto_used_megolm_sessions (
      conversation_id TEXT NOT NULL, sender_user_id TEXT NOT NULL, sender_device_id TEXT NOT NULL,
      session_id TEXT NOT NULL, message_id TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL,
      PRIMARY KEY(sender_user_id, sender_device_id, session_id)
    ) WITHOUT ROWID;
  `);
  for (const name of ["0023_crypto_revocation_epochs.sql","0024_crypto_device_approval.sql","0025_crypto_device_auth_tokens.sql","0026_crypto_device_revocation_tokens.sql"]) {
    sqlite.exec(readFileSync(new URL("../database/d1-migrations/"+name, import.meta.url), "utf8"));
  }
  const db = new SQLiteD1(sqlite);
  const conversation = "11111111-1111-4111-8111-111111111111";
  const secondConversation = "22222222-2222-4222-8222-222222222222";
  const alice = "alice-internal";
  const bob = "bob-internal";
  const curveKey = "A".repeat(43);
  sqlite.prepare("INSERT INTO users (id,user_id) VALUES (?,?)").run(alice,"alice_01");
  sqlite.prepare("INSERT INTO users (id,user_id) VALUES (?,?)").run(bob,"bob_01");
  sqlite.prepare("INSERT INTO conversations (id) VALUES (?), (?)").run(conversation, secondConversation);
  sqlite.prepare("INSERT INTO conversation_members (conversation_id,user_id) VALUES (?,?), (?,?), (?,?), (?,?)")
    .run(conversation,alice,conversation,bob,secondConversation,alice,secondConversation,bob);
  sqlite.prepare("INSERT INTO verified_contact_pairs (user_a_id,user_b_id) VALUES (?,?)").run(alice,bob);
  sqlite.prepare("INSERT INTO conversation_crypto_modes (conversation_id,protocol_version,enabled_at) VALUES (?,2,1), (?,2,1)")
    .run(conversation, secondConversation);
  const deviceKeys = id => JSON.stringify({ keys: { ["curve25519:"+id]: curveKey } });
  for (const [user,device] of [
    [alice,"alice-device-0001"],
    [bob,"bob-admin-device-01"],
    [bob,"bob-revoked-device"]
  ]) {
    sqlite.prepare("INSERT INTO crypto_devices (user_id,device_id,device_keys_json,created_at,updated_at,last_seen_at,revoked_at,approved_at,approved_by_device_id,device_auth_token_hash) VALUES (?,?,?,?,?,?,NULL,?,NULL,?)")
      .run(user,device,deviceKeys(device),1,1,1,1,testDeviceTokenHash(device));
  }
  if (seedLegacySessionIds) {
    sqlite.prepare("INSERT INTO crypto_conversation_epochs (conversation_id,epoch,updated_at) VALUES (?,1,1),(?,1,1)")
      .run(conversation,secondConversation);
    sqlite.prepare("INSERT INTO crypto_megolm_sessions (conversation_id,sender_user_id,sender_device_id,session_id,epoch,registered_at) VALUES (?,?,?,?,1,100)")
      .run(conversation,alice,"alice-device-0001","legacy-active-session-0001");
    sqlite.prepare("INSERT INTO crypto_used_megolm_sessions (conversation_id,sender_user_id,sender_device_id,session_id,message_id,created_at) VALUES (?,?,?,?,?,200)")
      .run(conversation,alice,"alice-device-0001","legacy-used-session-0001","legacy-message-0001");
  }
  sqlite.exec(readFileSync(new URL("../database/d1-migrations/0027_crypto_megolm_session_tombstones.sql", import.meta.url), "utf8"));
  return { db, sqlite, conversation, secondConversation, alice, bob, aliceDevice:"alice-device-0001", bobAdmin:"bob-admin-device-01", bobRevoked:"bob-revoked-device", curveKey };
}

const enabled = db => ({ DB: db, SECURECHAT_CRYPTO_V2_ENABLED: "true" });
const url = path => new URL("https://securechat.invalid"+path);
const request = (path, device, body, method="POST", token=testDeviceToken(device)) => new Request("https://securechat.invalid"+path, {
  method, headers: { "Content-Type":"application/json", "X-SecureChat-Device":device, "X-SecureChat-Device-Token":token }, body: body === undefined ? undefined : JSON.stringify(body)
});

async function registerSessionIn(f, conversationId, sessionId, expectedEpoch=1, now=1000) {
  return handleCryptoApi(
    request("/api/crypto/conversations/"+conversationId+"/sessions",f.aliceDevice,{session_id:sessionId,expected_epoch:expectedEpoch}),
    enabled(f.db), {id:f.alice,user_id:"alice_01"},
    {url:url("/api/crypto/conversations/"+conversationId+"/sessions"),now}
  );
}
async function registerSession(f, sessionId, expectedEpoch=1, now=1000) {
  return registerSessionIn(f, f.conversation, sessionId, expectedEpoch, now);
}
async function sendMessageIn(f, conversationId, sessionId, now=1002) {
  return handleCryptoApi(
    request("/api/crypto/conversations/"+conversationId+"/messages",f.aliceDevice,{
      encrypted_event:{algorithm:"m.megolm.v1.aes-sha2",ciphertext:"A".repeat(96),session_id:sessionId,sender_key:f.curveKey,device_id:f.aliceDevice}
    }),
    enabled(f.db), {id:f.alice,user_id:"alice_01"},
    {url:url("/api/crypto/conversations/"+conversationId+"/messages"),now}
  );
}
async function sendMessage(f, sessionId, now=1002) {
  return sendMessageIn(f, f.conversation, sessionId, now);
}
async function deliverRoomKey(f, sessionId, now=1001) {
  return handleCryptoApi(
    request("/api/crypto/to-device",f.aliceDevice,{
      event_type:"m.room.encrypted",to_device_purpose:"room-key",transaction_id:"room-key-delivery-"+sessionId,
      room_session:{conversation_id:f.conversation,session_id:sessionId},
      messages:{"@bob_01:securechat.invalid":{"bob-admin-device-01":{ciphertext:"olm-wrapped-room-key"},"bob-revoked-device":{ciphertext:"olm-wrapped-room-key"}}}
    }),
    enabled(f.db), {id:f.alice,user_id:"alice_01"},
    {url:url("/api/crypto/to-device"),now}
  );
}

test("migration 0027 tombstones legacy session IDs and retires pre-migration active sessions", async () => {
  const f=makeDatabase({seedLegacySessionIds:true});
  try {
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_megolm_session_ids").get().count,2,
      "both the legacy active registry and used-session ledger are backfilled");
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_megolm_sessions").get().count,0,
      "no pre-migration active registration survives the cutover");
    assert.equal(f.sqlite.prepare("SELECT epoch FROM crypto_conversation_epochs WHERE conversation_id=?").get(f.conversation).epoch,2);
    assert.equal(f.sqlite.prepare("SELECT epoch FROM crypto_conversation_epochs WHERE conversation_id=?").get(f.secondConversation).epoch,2,
      "all conversations advance so clients invalidate cached outbound sessions");
    assert.equal(f.sqlite.prepare("SELECT version FROM crypto_schema_versions WHERE id=1").get().version,27);

    for (const sessionId of ["legacy-active-session-0001","legacy-used-session-0001"]) {
      const attempt=await registerSession(f,sessionId,2,300);
      assert.equal(attempt.status,409,"a legacy session ID cannot be registered again after migration");
      assert.equal((await attempt.json()).error,"CRYPTO_MEGOLM_SESSION_STALE");
    }
  } finally { f.sqlite.close(); }
});

test("real SQLite SQL linearizes revoke against room-key delivery and Megolm sends", async () => {
  const f=makeDatabase();
  try {
    const registeredBefore=await registerSession(f,"meg-session-before-revoke-01");
    assert.equal(registeredBefore.status,200);
    assert.equal((await registeredBefore.json()).epoch,1);
    const deliveredBefore=await deliverRoomKey(f,"meg-session-before-revoke-01");
    assert.equal(deliveredBefore.status,200);
    assert.equal((await deliveredBefore.json()).queued,2);
    const preRevokeMessage=await sendMessage(f,"meg-session-before-revoke-01");
    assert.equal(preRevokeMessage.status,201);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM encrypted_messages").get().count,1);

    const registeredPending=await registerSession(f,"meg-session-pending-02");
    assert.equal(registeredPending.status,200);
    assert.equal((await registeredPending.json()).epoch,1);
    const deliveredPending=await deliverRoomKey(f,"meg-session-pending-02");
    assert.equal(deliveredPending.status,200);
    assert.equal((await deliveredPending.json()).queued,2);

    const revoke=await handleCryptoApi(
      request("/api/crypto/devices/"+f.bobRevoked+"/revoke",f.bobAdmin,{}),
      enabled(f.db), {id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/devices/"+f.bobRevoked+"/revoke"),now:2000}
    );
    assert.equal(revoke.status,200);
    assert.equal(f.sqlite.prepare("SELECT epoch FROM crypto_conversation_epochs WHERE conversation_id=?").get(f.conversation).epoch,2);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_to_device_inbox WHERE recipient_user_id=? AND recipient_device_id=?").get(f.bob,f.bobRevoked).count,0,
      "revocation must purge already queued key material for the revoked device");

    const survivingDeviceSync=await handleCryptoApi(
      request("/api/crypto/sync",f.bobAdmin,undefined,"GET"),
      enabled(f.db),{id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/sync"),now:2001}
    );
    assert.equal(survivingDeviceSync.status,200);
    const survivingState=await survivingDeviceSync.json();
    assert.deepEqual(survivingState.revocation_epochs,[
      {conversation_id:f.conversation,epoch:2},
      {conversation_id:f.secondConversation,epoch:2}
    ],"an online surviving device must observe every conversation epoch advanced by device revocation");
    const revokedDeviceSync=await handleCryptoApi(
      request("/api/crypto/sync",f.bobRevoked,undefined,"GET"),
      enabled(f.db),{id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/sync"),now:2001}
    );
    assert.equal(revokedDeviceSync.status,409,"a revoked device must not read epoch state or inbox after revocation");

    const staleDelivery=await deliverRoomKey(f,"meg-session-pending-02");
    assert.equal(staleDelivery.status,409);
    assert.equal((await staleDelivery.json()).error,"CRYPTO_MEGOLM_SESSION_STALE");
    const staleSend=await sendMessage(f,"meg-session-pending-02");
    assert.equal(staleSend.status,409);
    assert.equal((await staleSend.json()).error,"CRYPTO_MEGOLM_SESSION_STALE_OR_REUSED");
    // A sender that synced epoch 1 immediately before the revocation cannot
    // register a session after the server has advanced to epoch 2.
    const staleRegistration=await registerSession(f,"meg-session-raced-after-revoke-01",1,2001);
    assert.equal(staleRegistration.status,409);
    assert.equal((await staleRegistration.json()).error,"CRYPTO_MEGOLM_SESSION_STALE");

    const oldDistributedSessionSend=await sendMessage(f,"meg-session-before-revoke-01");
    assert.equal(oldDistributedSessionSend.status,409);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM encrypted_messages").get().count,1);

    const next=await registerSession(f,"meg-session-after-revoke-03",2,2001);
    assert.equal(next.status,200);
    assert.equal((await next.json()).epoch,2);
    assert.equal((await deliverRoomKey(f,"meg-session-after-revoke-03",2002)).status,200);
    assert.equal((await sendMessage(f,"meg-session-after-revoke-03",2003)).status,201);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM encrypted_messages").get().count,2);

    const offlineSync=await handleCryptoApi(
      request("/api/crypto/sync",f.aliceDevice,undefined,"GET"),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/sync"),now:3*24*60*60*1000}
    );
    assert.equal(offlineSync.status,200);
    const syncState=await offlineSync.json();
    assert.deepEqual(syncState.revocation_epochs,[{conversation_id:f.conversation,epoch:2}],
      "a device returning after three days must recover the latest state without a retained fan-out event");
    const recipientSync=await handleCryptoApi(
      request("/api/crypto/sync",f.bobAdmin,undefined,"GET"),
      enabled(f.db),{id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/sync"),now:3*24*60*60*1000}
    );
    assert.equal(recipientSync.status,200);
    const recipientState=await recipientSync.json();
    assert.equal(recipientState.events.length,3,
      "encrypted Olm room-key deliveries must remain available beyond the old one-hour TTL until ACK");
    assert.ok(recipientState.events.every(item=>item.event.type==="m.room.encrypted"));
  } finally { f.sqlite.close(); }
});

test("a distributed but unused Megolm session ID cannot be re-registered after revocation", async () => {
  const f=makeDatabase();
  try {
    const sessionId="meg-session-distributed-before-revoke-01";
    assert.equal((await registerSession(f,sessionId,1,1000)).status,200);
    assert.equal((await deliverRoomKey(f,sessionId,1001)).status,200,
      "the room key is delivered before revocation while the session has not sent a message");
    const receivedKey=await handleCryptoApi(
      request("/api/crypto/sync",f.bobRevoked,undefined,"GET"),
      enabled(f.db),{id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/sync"),now:1002}
    );
    assert.equal(receivedKey.status,200);
    const receivedState=await receivedKey.json();
    assert.equal(receivedState.events.length,1,"the soon-to-be-revoked device actually receives the old room key");
    const acknowledged=await handleCryptoApi(
      request("/api/crypto/sync/ack",f.bobRevoked,{event_ids:receivedState.events.map(item=>item.id)}),
      enabled(f.db),{id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/sync/ack"),now:1003}
    );
    assert.equal(acknowledged.status,200);
    assert.equal((await acknowledged.json()).acknowledged,1,"the old room key is consumed and removed from the inbox before revocation");
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_used_megolm_sessions WHERE session_id=?").get(sessionId).count,0,
      "the session is deliberately still absent from the used-message ledger");

    const revoke=await handleCryptoApi(
      request("/api/crypto/devices/"+f.bobRevoked+"/revoke",f.bobAdmin,{}),
      enabled(f.db),{id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/devices/"+f.bobRevoked+"/revoke"),now:1100}
    );
    assert.equal(revoke.status,200);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_megolm_sessions WHERE session_id=?").get(sessionId).count,0,
      "revocation removes the active registration");
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_megolm_session_ids WHERE sender_user_id=? AND sender_device_id=? AND session_id=?")
      .get(f.alice,f.aliceDevice,sessionId).count,1,
      "the permanent session-ID tombstone survives revocation");

    const attemptedReuse=await registerSession(f,sessionId,2,1200);
    assert.equal(attemptedReuse.status,409);
    assert.equal((await attemptedReuse.json()).error,"CRYPTO_MEGOLM_SESSION_STALE");
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_megolm_sessions WHERE session_id=?").get(sessionId).count,0);
  } finally { f.sqlite.close(); }
});

test("two concurrent sends cannot persist two messages under one Megolm session", async () => {
  const f=makeDatabase();
  try {
    const sessionId="meg-session-concurrent-double-send-01";
    assert.equal((await registerSession(f,sessionId)).status,200);
    const results=await Promise.all([
      sendMessage(f,sessionId,1100),
      sendMessage(f,sessionId,1100)
    ]);
    assert.equal(results.filter(response=>response.status===201).length,1);
    assert.equal(results.filter(response=>response.status===409).length,1);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM encrypted_messages").get().count,1);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_used_megolm_sessions WHERE sender_user_id=? AND sender_device_id=? AND session_id=?")
      .get(f.alice,f.aliceDevice,sessionId).count,1);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_megolm_sessions WHERE sender_user_id=? AND sender_device_id=? AND session_id=?")
      .get(f.alice,f.aliceDevice,sessionId).count,0);
  } finally { f.sqlite.close(); }
});

test("a Megolm session ID cannot be registered in another conversation or reused after send", async () => {
  const f=makeDatabase();
  try {
    const sessionId="meg-session-global-device-scope-01";
    assert.equal((await registerSession(f,sessionId)).status,200);
    const crossConversation=await registerSessionIn(f,f.secondConversation,sessionId,1,1001);
    assert.equal(crossConversation.status,409);
    assert.equal((await crossConversation.json()).error,"CRYPTO_MEGOLM_SESSION_STALE");

    assert.equal((await sendMessage(f,sessionId,1002)).status,201);
    const afterUse=await registerSessionIn(f,f.secondConversation,sessionId,1,1003);
    assert.equal(afterUse.status,409);
    assert.equal((await afterUse.json()).error,"CRYPTO_MEGOLM_SESSION_STALE");
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_megolm_sessions WHERE sender_user_id=? AND sender_device_id=? AND session_id=?")
      .get(f.alice,f.aliceDevice,sessionId).count,0);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_used_megolm_sessions WHERE sender_user_id=? AND sender_device_id=? AND session_id=?")
      .get(f.alice,f.aliceDevice,sessionId).count,1);
  } finally { f.sqlite.close(); }
});

test("concurrent One-Time PreKey claims return one key only once across two approved devices", async () => {
  const f=makeDatabase();
  try {
    const secondRequester="alice-device-0002";
    f.sqlite.prepare("INSERT INTO crypto_devices (user_id,device_id,device_keys_json,created_at,updated_at,last_seen_at,revoked_at,approved_at,approved_by_device_id,device_auth_token_hash) VALUES (?,?,?,1,1,1,NULL,1,?,?)")
      .run(f.alice,secondRequester,"{}",f.aliceDevice,testDeviceTokenHash(secondRequester));
    f.sqlite.prepare("INSERT INTO crypto_one_time_keys (id,user_id,device_id,key_id,algorithm,key_json,is_fallback,created_at,claimed_at,claimed_by_user_id,claimed_by_device_id) VALUES (?,?,?,?,?,?,0,100,NULL,NULL,NULL)")
      .run("otk-row-0001",f.bob,"bob-admin-device-01","signed_curve25519:one-time-001","signed_curve25519",JSON.stringify({key:"B".repeat(43),signatures:{}}));

    const body={one_time_keys:{"@bob_01:securechat.invalid":{"bob-admin-device-01":"signed_curve25519"}}};
    const claim=(deviceId)=>handleCryptoApi(
      request("/api/crypto/keys/claim",deviceId,body),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/keys/claim"),now:1200}
    );
    const results=await Promise.all([claim(f.aliceDevice),claim(secondRequester)]);
    assert.ok(results.every(response=>response.status===200));
    const payloads=await Promise.all(results.map(response=>response.json()));
    const claimedIds=payloads.flatMap(payload=>Object.values(payload.one_time_keys?.["@bob_01:securechat.invalid"]?.["bob-admin-device-01"]||{}));
    assert.equal(claimedIds.length,1,"a one-time prekey must be returned to at most one concurrent claimant");
    assert.equal(claimedIds[0].key,"B".repeat(43));
    const stored=f.sqlite.prepare("SELECT claimed_at,claimed_by_user_id,claimed_by_device_id FROM crypto_one_time_keys WHERE id='otk-row-0001'").get();
    assert.equal(stored.claimed_at,1200);
    assert.equal(stored.claimed_by_user_id,f.alice);
    assert.ok([f.aliceDevice,secondRequester].includes(stored.claimed_by_device_id));
  } finally { f.sqlite.close(); }
});

test("fallback PreKeys are reusable only while their device remains approved and active", async () => {
  const f=makeDatabase();
  try {
    f.sqlite.prepare("INSERT INTO crypto_one_time_keys (id,user_id,device_id,key_id,algorithm,key_json,is_fallback,created_at,claimed_at,claimed_by_user_id,claimed_by_device_id) VALUES (?,?,?,?,?,?,1,100,NULL,NULL,NULL)")
      .run("fallback-row-0001",f.bob,f.bobAdmin,"signed_curve25519:fallback-001","signed_curve25519",JSON.stringify({key:"F".repeat(43),signatures:{}}));
    const body={one_time_keys:{"@bob_01:securechat.invalid":{"bob-admin-device-01":"signed_curve25519"}}};
    const claim=()=>handleCryptoApi(
      request("/api/crypto/keys/claim",f.aliceDevice,body),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/keys/claim"),now:1300}
    );
    const first=await claim(), second=await claim();
    assert.equal(first.status,200);
    assert.equal(second.status,200);
    const firstPayload=await first.json(), secondPayload=await second.json();
    const firstKey=firstPayload.one_time_keys["@bob_01:securechat.invalid"]["bob-admin-device-01"];
    const secondKey=secondPayload.one_time_keys["@bob_01:securechat.invalid"]["bob-admin-device-01"];
    assert.deepEqual(secondKey,firstKey,"fallback prekeys intentionally remain reusable while they are current");
    const stored=f.sqlite.prepare("SELECT claimed_at,claimed_by_user_id,claimed_by_device_id FROM crypto_one_time_keys WHERE id='fallback-row-0001'").get();
    assert.equal(stored.claimed_at,1300);
    assert.equal(stored.claimed_by_user_id,f.alice);
    assert.equal(stored.claimed_by_device_id,f.aliceDevice);
  } finally { f.sqlite.close(); }
});

test("One-Time PreKey upload reports the replenished count and keeps one current fallback", async () => {
  const f=makeDatabase();
  try {
    const subtle=globalThis.crypto.subtle;
    const ed=await subtle.generateKey({name:"Ed25519"},true,["sign","verify"]);
    const edPublic=Buffer.from(new Uint8Array(await subtle.exportKey("raw",ed.publicKey))).toString("base64");
    const keys={keys:{
      ["curve25519:"+f.bobAdmin]:f.curveKey,
      ["ed25519:"+f.bobAdmin]:edPublic
    }};
    f.sqlite.prepare("UPDATE crypto_devices SET device_keys_json=? WHERE user_id=? AND device_id=?")
      .run(JSON.stringify(keys),f.bob,f.bobAdmin);
    const token=testDeviceToken(f.bobAdmin);
    const signature=Buffer.from(new Uint8Array(await subtle.sign(
      {name:"Ed25519"},ed.privateKey,deviceAuthTokenMessage("bob_01",f.bobAdmin,token)
    ))).toString("base64");

    const upload=body=>handleCryptoApi(
      request("/api/crypto/keys/upload",f.bobAdmin,{
        device_auth_signature:signature,
        ...body
      }),
      enabled(f.db),{id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/keys/upload"),now:1500}
    );
    const first=await upload({
      one_time_keys:{"signed_curve25519:upload-otk-001":{key:"U".repeat(43),signatures:{}}},
      fallback_keys:{"signed_curve25519:upload-fallback-001":{key:"V".repeat(43),signatures:{}}}
    });
    assert.equal(first.status,200);
    const firstState=await first.json();
    assert.equal(firstState.one_time_key_counts.signed_curve25519,1);
    assert.deepEqual(firstState.unused_fallback_key_types,["signed_curve25519"]);

    const empty=await upload({one_time_keys:{},fallback_keys:{}});
    assert.equal(empty.status,200);
    const depleted=await empty.json();
    assert.equal(depleted.one_time_key_counts.signed_curve25519,1);
    assert.deepEqual(depleted.unused_fallback_key_types,["signed_curve25519"]);

    const replaceFallback=await upload({
      one_time_keys:{},
      fallback_keys:{"signed_curve25519:upload-fallback-002":{key:"W".repeat(43),signatures:{}}}
    });
    assert.equal(replaceFallback.status,200);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_one_time_keys WHERE user_id=? AND device_id=? AND is_fallback=1").get(f.bob,f.bobAdmin).count,1);
    assert.equal(f.sqlite.prepare("SELECT key_id FROM crypto_one_time_keys WHERE user_id=? AND device_id=? AND is_fallback=1").get(f.bob,f.bobAdmin).key_id,"signed_curve25519:upload-fallback-002");
  } finally { f.sqlite.close(); }
});

test("a revoked device cannot republish One-Time or fallback PreKeys after upload preflight", async () => {
  const f=makeDatabase();
  try {
    const subtle=globalThis.crypto.subtle;
    const ed=await subtle.generateKey({name:"Ed25519"},true,["sign","verify"]);
    const edPublic=Buffer.from(new Uint8Array(await subtle.exportKey("raw",ed.publicKey))).toString("base64");
    const keys={keys:{
      ["curve25519:"+f.bobAdmin]:f.curveKey,
      ["ed25519:"+f.bobAdmin]:edPublic
    }};
    f.sqlite.prepare("UPDATE crypto_devices SET device_keys_json=? WHERE user_id=? AND device_id=?")
      .run(JSON.stringify(keys),f.bob,f.bobAdmin);
    const token=testDeviceToken(f.bobAdmin);
    const signature=Buffer.from(new Uint8Array(await subtle.sign(
      {name:"Ed25519"},ed.privateKey,deviceAuthTokenMessage("bob_01",f.bobAdmin,token)
    ))).toString("base64");

    const preflightSql="SELECT approved_at, device_auth_token_hash FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL";
    const originalPrepare=f.db.prepare.bind(f.db);
    let revoked=false;
    f.db.prepare=(sql)=>{
      const statement=originalPrepare(sql);
      if(sql===preflightSql&&!revoked){
        const originalFirst=statement.first.bind(statement);
        statement.first=async()=>{
          const row=await originalFirst();
          if(row&&!revoked){
            revoked=true;
            f.sqlite.prepare("UPDATE crypto_devices SET revoked_at=1600 WHERE user_id=? AND device_id=?").run(f.bob,f.bobAdmin);
          }
          return row;
        };
      }
      return statement;
    };

    const response=await handleCryptoApi(
      request("/api/crypto/keys/upload",f.bobAdmin,{
        device_auth_signature:signature,
        one_time_keys:{"signed_curve25519:after-revoke-001":{key:"Z".repeat(43),signatures:{}}},
        fallback_keys:{"signed_curve25519:after-revoke-fallback":{key:"Y".repeat(43),signatures:{}}}
      }),
      enabled(f.db),{id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/keys/upload"),now:1600}
    );
    assert.equal(response.status,409);
    assert.equal((await response.json()).error,"CRYPTO_DEVICE_NOT_REGISTERED");
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_one_time_keys WHERE user_id=? AND device_id=?").get(f.bob,f.bobAdmin).count,0,
      "the in-statement active-device predicate must prevent writes after revocation");
    assert.equal(revoked,true);
  } finally { f.sqlite.close(); }
});

test("a device revoked after the eligibility read cannot leak its queued One-Time or fallback PreKeys", async () => {
  const f=makeDatabase();
  try {
    for (const [id,keyId,isFallback] of [
      ["otk-race-row","signed_curve25519:race-otk",0],
      ["fallback-race-row","signed_curve25519:race-fallback",1]
    ]) {
      f.sqlite.prepare("INSERT INTO crypto_one_time_keys (id,user_id,device_id,key_id,algorithm,key_json,is_fallback,created_at,claimed_at,claimed_by_user_id,claimed_by_device_id) VALUES (?,?,?,?,?,?,?,100,NULL,NULL,NULL)")
        .run(id,f.bob,f.bobAdmin,keyId,"signed_curve25519",JSON.stringify({key:"R".repeat(43),signatures:{}}),isFallback);
    }

    const eligibilitySql="SELECT 1 AS ok FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL AND device_auth_token_hash IS NOT NULL";
    const originalPrepare=f.db.prepare.bind(f.db);
    let revoked=false;
    f.db.prepare=(sql)=>{
      const statement=originalPrepare(sql);
      if(sql===eligibilitySql){
        const originalFirst=statement.first.bind(statement);
        statement.first=async()=>{
          const row=await originalFirst();
          if(row&&!revoked){
            revoked=true;
            f.sqlite.prepare("UPDATE crypto_devices SET revoked_at=1400 WHERE user_id=? AND device_id=?").run(f.bob,f.bobAdmin);
          }
          return row;
        };
      }
      return statement;
    };

    const response=await handleCryptoApi(
      request("/api/crypto/keys/claim",f.aliceDevice,{
        one_time_keys:{"@bob_01:securechat.invalid":{"bob-admin-device-01":"signed_curve25519"}}
      }),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/keys/claim"),now:1400}
    );
    assert.equal(response.status,200);
    const payload=await response.json();
    assert.deepEqual(payload.one_time_keys,{"@bob_01:securechat.invalid":{}});
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_one_time_keys WHERE user_id=? AND device_id=? AND claimed_at IS NOT NULL").get(f.bob,f.bobAdmin).count,0);
    assert.equal(revoked,true);
  } finally { f.sqlite.close(); }
});

test("two same-millisecond revoke requests advance the epoch only once", async () => {
  const f=makeDatabase();
  try {
    const revoke = () => handleCryptoApi(
      request("/api/crypto/devices/"+f.bobRevoked+"/revoke",f.bobAdmin,{}),
      enabled(f.db),{id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/devices/"+f.bobRevoked+"/revoke"),now:1700}
    );
    const results=await Promise.all([revoke(),revoke()]);
    assert.ok(results.every(response=>response.status===200||response.status===409));
    assert.equal(f.sqlite.prepare("SELECT epoch FROM crypto_conversation_epochs WHERE conversation_id=?").get(f.conversation).epoch,2,
      "duplicate revoke operations with an identical millisecond timestamp must not increment the epoch twice");
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_megolm_sessions").get().count,0);
  } finally { f.sqlite.close(); }
});

test("concurrent key delivery and revocation leave no queued key for the revoked device", async () => {
  const f=makeDatabase();
  try {
    assert.equal((await registerSession(f,"meg-session-concurrent-delivery-01")).status,200);
    const deliveryPromise=deliverRoomKey(f,"meg-session-concurrent-delivery-01",1500);
    const revokePromise=handleCryptoApi(
      request("/api/crypto/devices/"+f.bobRevoked+"/revoke",f.bobAdmin,{}),
      enabled(f.db),{id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/devices/"+f.bobRevoked+"/revoke"),now:1500}
    );
    const [delivery,revoke]=await Promise.all([deliveryPromise,revokePromise]);
    assert.equal(revoke.status,200);
    assert.ok(delivery.status===200 || delivery.status===409);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_to_device_inbox WHERE recipient_user_id=? AND recipient_device_id=?").get(f.bob,f.bobRevoked).count,0,
      "whether delivery linearizes before or after revocation, no key may remain in the revoked device inbox");
    const staleSend=await sendMessage(f,"meg-session-concurrent-delivery-01",1501);
    assert.equal(staleSend.status,409);
  } finally { f.sqlite.close(); }
});

test("concurrent Megolm send and revocation linearize in one D1 transaction order", async () => {
  const f=makeDatabase();
  try {
    assert.equal((await registerSession(f,"meg-session-concurrent-send-01")).status,200);
    assert.equal((await deliverRoomKey(f,"meg-session-concurrent-send-01")).status,200);
    const sendPromise=sendMessage(f,"meg-session-concurrent-send-01",1600);
    const revokePromise=handleCryptoApi(
      request("/api/crypto/devices/"+f.bobRevoked+"/revoke",f.bobAdmin,{}),
      enabled(f.db),{id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/devices/"+f.bobRevoked+"/revoke"),now:1600}
    );
    const [send,revoke]=await Promise.all([sendPromise,revokePromise]);
    assert.equal(revoke.status,200);
    assert.ok(send.status===201 || send.status===409);
    const count=f.sqlite.prepare("SELECT COUNT(*) AS count FROM encrypted_messages").get().count;
    assert.equal(count,send.status===201?1:0,
      "a send is accepted only if its atomic batch commits before the revocation batch");
    const after=await sendMessage(f,"meg-session-concurrent-send-01",1601);
    assert.equal(after.status,409,"after revocation commits, the old session must always be rejected");
  } finally { f.sqlite.close(); }
});

test("a stale caller cannot reuse a session row already registered under a newer epoch", async () => {
  const f=makeDatabase();
  try {
    f.sqlite.prepare("UPDATE crypto_conversation_epochs SET epoch=2 WHERE conversation_id=?").run(f.conversation);
    f.sqlite.prepare("INSERT INTO crypto_megolm_sessions (conversation_id,sender_user_id,sender_device_id,session_id,epoch,registered_at) VALUES (?,?,?,?,2,1000)")
      .run(f.conversation,f.alice,f.aliceDevice,"meg-session-current-epoch-01");
    const stale=await registerSession(f,"meg-session-current-epoch-01",1,1001);
    assert.equal(stale.status,409);
    assert.equal((await stale.json()).error,"CRYPTO_MEGOLM_SESSION_STALE");
  } finally { f.sqlite.close(); }
});

test("abandoned Megolm registrations are capped and expired rows are collected on the next registration", async () => {
  const f=makeDatabase();
  try {
    for (let index=0; index<100; index++) {
      const response=await registerSession(f,"meg-session-pending-"+String(index).padStart(3,"0"),1,1000);
      assert.equal(response.status,200);
    }
    const overflow=await registerSession(f,"meg-session-pending-overflow",1,1000);
    assert.equal(overflow.status,429);
    assert.equal((await overflow.json()).error,"CRYPTO_MEGOLM_SESSION_QUEUE_FULL");
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_megolm_sessions").get().count,100);

    const afterExpiry=await registerSession(f,"meg-session-after-expiry",1,3_602_001);
    assert.equal(afterExpiry.status,200);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_megolm_sessions").get().count,1,
      "expired abandoned registrations must be deleted before inserting a new one");
    const reusedExpired=await registerSession(f,"meg-session-pending-000",1,3_602_002);
    assert.equal(reusedExpired.status,409,"an expired registration must remain permanently tombstoned");
    assert.equal((await reusedExpired.json()).error,"CRYPTO_MEGOLM_SESSION_STALE");
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_megolm_session_ids WHERE sender_user_id=? AND sender_device_id=? AND session_id=?")
      .get(f.alice,f.aliceDevice,"meg-session-pending-000").count,1);
  } finally { f.sqlite.close(); }
});

test("an already-enrolled device can restore its auth context without a second Olm machine", async () => {
  const f=makeDatabase();
  try {
    const token=testDeviceToken(f.aliceDevice);
    const response=await handleCryptoApi(
      request("/api/crypto/devices/auth-token",f.aliceDevice,{}),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/devices/auth-token"),now:2350}
    );
    assert.equal(response.status,200);
    assert.equal((await response.json()).alreadyRegistered,true);
  } finally { f.sqlite.close(); }
});

test("an existing device can bootstrap its token only with its own Ed25519 private key", async () => {
  const f=makeDatabase();
  try {
    const subtle=globalThis.crypto.subtle;
    const ed=await subtle.generateKey({name:"Ed25519"},true,["sign","verify"]);
    const edPublic=Buffer.from(new Uint8Array(await subtle.exportKey("raw",ed.publicKey))).toString("base64");
    const keys={keys:{
      ["curve25519:"+f.aliceDevice]:f.curveKey,
      ["ed25519:"+f.aliceDevice]:edPublic
    }};
    f.sqlite.prepare("UPDATE crypto_devices SET device_keys_json=?, device_auth_token_hash=NULL WHERE user_id=? AND device_id=?")
      .run(JSON.stringify(keys),f.alice,f.aliceDevice);
    const token=testDeviceToken(f.aliceDevice);
    const signature=Buffer.from(new Uint8Array(await subtle.sign(
      {name:"Ed25519"},ed.privateKey,deviceAuthTokenMessage("alice_01",f.aliceDevice,token)
    ))).toString("base64");
    const response=await handleCryptoApi(
      request("/api/crypto/devices/auth-token",f.aliceDevice,{
        device_auth_signature:signature
      }),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/devices/auth-token"),now:2400}
    );
    assert.equal(response.status,200);
    assert.equal((await response.json()).registered,true);
    assert.equal(f.sqlite.prepare("SELECT device_auth_token_hash FROM crypto_devices WHERE user_id=? AND device_id=?").get(f.alice,f.aliceDevice).device_auth_token_hash,testDeviceTokenHash(f.aliceDevice));
    const sync=await handleCryptoApi(
      request("/api/crypto/sync",f.aliceDevice,undefined,"GET"),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/sync"),now:2401}
    );
    assert.equal(sync.status,200);
  } finally { f.sqlite.close(); }
});

test("an account session cannot impersonate a different active device ID without its device token", async () => {
  const f=makeDatabase();
  try {
    const spoofed=await handleCryptoApi(
      request("/api/crypto/sync",f.aliceDevice,undefined,"GET",testDeviceToken("alice-revoked-device")),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/sync"),now:2500}
    );
    assert.equal(spoofed.status,409);
    assert.equal((await spoofed.json()).error,"CRYPTO_DEVICE_NOT_REGISTERED");
  } finally { f.sqlite.close(); }
});

test("a newly registered device stays pending until an existing approved device approves it", async () => {
  const f=makeDatabase();
  try {
    const subtle=globalThis.crypto.subtle;
    const identity=await subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
    const identityPublic=new Uint8Array(await subtle.exportKey("raw",identity.publicKey));
    const b64=bytes=>Buffer.from(bytes).toString("base64");
    f.sqlite.prepare("INSERT INTO user_keys (user_id,identity_signing_public_key) VALUES (?,?)").run(f.alice,b64(identityPublic));

    const deviceId="SC_NEW_DEVICE_00000000000000000000000000000001";
    const curve=await subtle.generateKey({name:"X25519"},true,["deriveBits"]);
    const curvePublic=b64(new Uint8Array(await subtle.exportKey("raw",curve.publicKey)));
    const ed=await subtle.generateKey({name:"Ed25519"},true,["sign","verify"]);
    const edPublic=b64(new Uint8Array(await subtle.exportKey("raw",ed.publicKey)));
    const deviceAuthToken=testDeviceToken(deviceId);
    const deviceAuthSignature=b64(new Uint8Array(await subtle.sign({name:"Ed25519"},ed.privateKey,deviceAuthTokenMessage("alice_01",deviceId,deviceAuthToken))));
    const deviceKeys={
      user_id:"@alice_01:securechat.invalid",
      device_id:deviceId,
      algorithms:["m.olm.v1.curve25519-aes-sha2","m.megolm.v1.aes-sha2"],
      keys:{["curve25519:"+deviceId]:curvePublic,["ed25519:"+deviceId]:edPublic}
    };
    const signature=new Uint8Array(await subtle.sign(
      {name:"ECDSA",hash:"SHA-256"},identity.privateKey,
      deviceAuthorizationMessage("alice_01",deviceId,curvePublic,edPublic)
    ));
    const upload=await handleCryptoApi(
      request("/api/crypto/keys/upload",deviceId,{
        device_keys:deviceKeys,
        account_authorization_signature:b64(signature),
        device_auth_token:deviceAuthToken,
        device_auth_signature:deviceAuthSignature,
        one_time_keys:{},
        fallback_keys:{}
      }),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/keys/upload"),now:3000}
    );
    assert.equal(upload.status,200);
    assert.equal((await upload.json()).approval_required,true);
    assert.equal(f.sqlite.prepare("SELECT approved_at FROM crypto_devices WHERE user_id=? AND device_id=?").get(f.alice,deviceId).approved_at,null);

    const pendingSync=await handleCryptoApi(
      request("/api/crypto/sync",deviceId,undefined,"GET"),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/sync"),now:3001}
    );
    assert.equal(pendingSync.status,409);
    assert.equal((await pendingSync.json()).error,"CRYPTO_DEVICE_NOT_REGISTERED");

    const approve=await handleCryptoApi(
      request("/api/crypto/devices/"+deviceId+"/approve","alice-device-0001",{}),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/devices/"+deviceId+"/approve"),now:3002}
    );
    assert.equal(approve.status,200);
    assert.equal((await approve.json()).approved,true);
    const approvedRow=f.sqlite.prepare("SELECT approved_by_device_id, device_auth_token_hash FROM crypto_devices WHERE user_id=? AND device_id=?").get(f.alice,deviceId);
    assert.equal(approvedRow.approved_by_device_id,"alice-device-0001");
    assert.equal(approvedRow.device_auth_token_hash,testDeviceTokenHash(deviceId));

    const approvedSync=await handleCryptoApi(
      request("/api/crypto/sync",deviceId,undefined,"GET"),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/sync"),now:3003}
    );
    assert.equal(approvedSync.status,200);
  } finally { f.sqlite.close(); }
});

test("device approval bootstrap is selected atomically and a second new device remains pending", async () => {
  const f=makeDatabase();
  try {
    f.sqlite.prepare("UPDATE crypto_devices SET revoked_at=10 WHERE user_id=? AND device_id=?")
      .run(f.alice,f.aliceDevice);
    const subtle=globalThis.crypto.subtle;
    const identity=await subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
    const identityPublic=Buffer.from(new Uint8Array(await subtle.exportKey("raw",identity.publicKey))).toString("base64");
    f.sqlite.prepare("INSERT INTO user_keys (user_id,identity_signing_public_key) VALUES (?,?)").run(f.alice,identityPublic);

    async function upload(deviceId, now, sessionCreatedAt=now) {
      const curve=await subtle.generateKey({name:"X25519"},true,["deriveBits"]);
      const curvePublic=Buffer.from(new Uint8Array(await subtle.exportKey("raw",curve.publicKey))).toString("base64");
      const ed=await subtle.generateKey({name:"Ed25519"},true,["sign","verify"]);
      const edPublic=Buffer.from(new Uint8Array(await subtle.exportKey("raw",ed.publicKey))).toString("base64");
      const token=testDeviceToken(deviceId);
      const deviceAuthSignature=Buffer.from(new Uint8Array(await subtle.sign(
        {name:"Ed25519"},ed.privateKey,deviceAuthTokenMessage("alice_01",deviceId,token)
      ))).toString("base64");
      const keys={
        user_id:"@alice_01:securechat.invalid",device_id:deviceId,
        algorithms:["m.olm.v1.curve25519-aes-sha2","m.megolm.v1.aes-sha2"],
        keys:{["curve25519:"+deviceId]:curvePublic,["ed25519:"+deviceId]:edPublic}
      };
      const accountSignature=Buffer.from(new Uint8Array(await subtle.sign(
        {name:"ECDSA",hash:"SHA-256"},identity.privateKey,
        deviceAuthorizationMessage("alice_01",deviceId,curvePublic,edPublic)
      ))).toString("base64");
      return handleCryptoApi(
        request("/api/crypto/keys/upload",deviceId,{
          device_keys:keys,account_authorization_signature:accountSignature,
          device_auth_token:token,device_auth_signature:deviceAuthSignature,
          one_time_keys:{},fallback_keys:{}
        }),
        enabled(f.db),{id:f.alice,user_id:"alice_01",created_at:sessionCreatedAt},
        {url:url("/api/crypto/keys/upload"),now}
      );
    }

    const bootstrapId="SC_BOOTSTRAP_00000000000000000000000000000001";
    const staleSession=await upload(bootstrapId,3000,3000-16*60*1000);
    assert.equal(staleSession.status,428);
    assert.equal((await staleSession.json()).error,"CRYPTO_DEVICE_RECOVERY_REAUTH_REQUIRED");
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_devices WHERE user_id=? AND device_id=?").get(f.alice,bootstrapId).count,0,
      "a stale account cookie must not create a recovery device after the last trusted device is revoked");

    const first=await upload(bootstrapId,3001,3001);
    assert.equal(first.status,200);
    assert.equal((await first.json()).approval_required,false);
    assert.equal(f.sqlite.prepare("SELECT approved_at FROM crypto_devices WHERE user_id=? AND device_id=?").get(f.alice,bootstrapId).approved_at,3001);

    const secondId="SC_SECOND_DEVICE_00000000000000000000000000000001";
    const second=await upload(secondId,3002,3002);
    assert.equal(second.status,200);
    assert.equal((await second.json()).approval_required,true);
    assert.equal(f.sqlite.prepare("SELECT approved_at FROM crypto_devices WHERE user_id=? AND device_id=?").get(f.alice,secondId).approved_at,null);
  } finally { f.sqlite.close(); }
});

test("a pending device can self-recover only after a fresh login when no approved device remains", async () => {
  const f=makeDatabase();
  try {
    const pendingId="SC_PENDING_RECOVERY_000000000000000000000001";
    f.sqlite.prepare("INSERT INTO crypto_devices (user_id,device_id,device_keys_json,created_at,updated_at,last_seen_at,revoked_at,approved_at,approved_by_device_id,device_auth_token_hash) VALUES (?,?,?,1,1,1,NULL,NULL,NULL,?)")
      .run(f.alice,pendingId,"{}",testDeviceTokenHash(pendingId));

    const requestRecovery=createdAt=>handleCryptoApi(
      request("/api/crypto/devices/recovery-approve",pendingId,{}),
      enabled(f.db),{id:f.alice,user_id:"alice_01",created_at:createdAt},
      {url:url("/api/crypto/devices/recovery-approve"),now:1000}
    );
    const blockedWhileApproved=await requestRecovery(1000-16*60*1000);
    assert.equal(blockedWhileApproved.status,200);
    assert.equal((await blockedWhileApproved.json()).approval_required,true);
    assert.equal(f.sqlite.prepare("SELECT approved_at FROM crypto_devices WHERE user_id=? AND device_id=?").get(f.alice,pendingId).approved_at,null);

    f.sqlite.prepare("UPDATE crypto_devices SET revoked_at=10 WHERE user_id=? AND device_id=?")
      .run(f.alice,f.aliceDevice);
    const staleLogin=await requestRecovery(1000-16*60*1000);
    assert.equal(staleLogin.status,428);
    assert.equal((await staleLogin.json()).error,"CRYPTO_DEVICE_RECOVERY_REAUTH_REQUIRED");

    const freshLogin=await handleCryptoApi(
      request("/api/crypto/devices/recovery-approve",pendingId,{}),
      enabled(f.db),{id:f.alice,user_id:"alice_01",created_at:1001},
      {url:url("/api/crypto/devices/recovery-approve"),now:1001}
    );
    assert.equal(freshLogin.status,200);
    assert.equal((await freshLogin.json()).recovered,true);
    const recovered=f.sqlite.prepare("SELECT approved_at,approved_by_device_id FROM crypto_devices WHERE user_id=? AND device_id=?").get(f.alice,pendingId);
    assert.equal(recovered.approved_at,1001);
    assert.equal(recovered.approved_by_device_id,null);
  } finally { f.sqlite.close(); }
});

test("a revoked device ID cannot be revived by re-uploading correctly signed keys", async () => {
  const f=makeDatabase();
  try {
    const subtle=globalThis.crypto.subtle;
    const identity=await subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
    const identityPublic=Buffer.from(new Uint8Array(await subtle.exportKey("raw",identity.publicKey))).toString("base64");
    f.sqlite.prepare("INSERT INTO user_keys (user_id,identity_signing_public_key) VALUES (?,?)").run(f.alice,identityPublic);
    const curve=await subtle.generateKey({name:"X25519"},true,["deriveBits"]);
    const curvePublic=Buffer.from(new Uint8Array(await subtle.exportKey("raw",curve.publicKey))).toString("base64");
    const ed=await subtle.generateKey({name:"Ed25519"},true,["sign","verify"]);
    const edPublic=Buffer.from(new Uint8Array(await subtle.exportKey("raw",ed.publicKey))).toString("base64");
    const deviceId=f.bobRevoked;
    const token=testDeviceToken(deviceId);
    const deviceAuthSignature=Buffer.from(new Uint8Array(await subtle.sign(
      {name:"Ed25519"},ed.privateKey,deviceAuthTokenMessage("bob_01",deviceId,token)
    ))).toString("base64");
    const deviceKeys={
      user_id:"@bob_01:securechat.invalid",device_id:deviceId,
      algorithms:["m.olm.v1.curve25519-aes-sha2","m.megolm.v1.aes-sha2"],
      keys:{["curve25519:"+deviceId]:curvePublic,["ed25519:"+deviceId]:edPublic}
    };
    const accountSignature=Buffer.from(new Uint8Array(await subtle.sign(
      {name:"ECDSA",hash:"SHA-256"},identity.privateKey,
      deviceAuthorizationMessage("bob_01",deviceId,curvePublic,edPublic)
    ))).toString("base64");
    f.sqlite.prepare("UPDATE crypto_devices SET device_keys_json=?,account_authorization_signature=?,revoked_at=10 WHERE user_id=? AND device_id=?")
      .run(JSON.stringify(deviceKeys),accountSignature,f.bob,deviceId);

    const response=await handleCryptoApi(
      request("/api/crypto/keys/upload",deviceId,{
        device_keys:deviceKeys,account_authorization_signature:accountSignature,
        device_auth_signature:deviceAuthSignature,one_time_keys:{},fallback_keys:{}
      }),
      enabled(f.db),{id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/keys/upload"),now:3000}
    );
    assert.equal(response.status,409);
    assert.equal((await response.json()).error,"CRYPTO_DEVICE_REVOKED");
    assert.equal(f.sqlite.prepare("SELECT revoked_at FROM crypto_devices WHERE user_id=? AND device_id=?").get(f.bob,deviceId).revoked_at,10);
  } finally { f.sqlite.close(); }
});

test("encrypted to-device inbox has a bounded durable queue and rejects overflow", async () => {
  const f=makeDatabase();
  try {
    const registered=await registerSession(f,"meg-session-queue-cap-01");
    assert.equal(registered.status,200);
    const insert=f.sqlite.prepare("INSERT INTO crypto_to_device_inbox VALUES (?,?,?,?,?,?,?,?,?,?)");
    for(let i=0;i<500;i++) insert.run(
      "queue-"+String(i).padStart(28,"0"),f.bob,"bob-admin-device-01",f.alice,f.aliceDevice,
      "m.room.encrypted","{}","queued-old-"+i,1,Number.MAX_SAFE_INTEGER
    );
    const response=await handleCryptoApi(
      request("/api/crypto/to-device",f.aliceDevice,{
        event_type:"m.room.encrypted",to_device_purpose:"room-key",transaction_id:"queue-overflow-transaction",
        room_session:{conversation_id:f.conversation,session_id:"meg-session-queue-cap-01"},
        messages:{"@bob_01:securechat.invalid":{"bob-admin-device-01":{ciphertext:"olm-wrapped-room-key"}}}
      }),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/to-device"),now:4000}
    );
    assert.equal(response.status,429);
    assert.equal((await response.json()).error,"CRYPTO_TO_DEVICE_QUEUE_FULL");
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_to_device_inbox WHERE recipient_user_id=? AND recipient_device_id=?").get(f.bob,"bob-admin-device-01").count,500);
  } finally { f.sqlite.close(); }
});

test("V2 cutover is blocked while either account has a pending device", async () => {
  const f=makeDatabase();
  try {
    f.sqlite.prepare("INSERT INTO crypto_devices (user_id,device_id,device_keys_json,created_at,updated_at,last_seen_at,revoked_at,approved_at,approved_by_device_id) VALUES (?,?,?,?,?,?,NULL,NULL,NULL)")
      .run(f.alice,"SC_PENDING_DEVICE_00000001","{}",1,1,1);
    const response=await handleCryptoApi(
      request("/api/crypto/conversations/"+f.conversation+"/mode",f.aliceDevice,{}),
      enabled(f.db),{id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/conversations/"+f.conversation+"/mode"),now:3500}
    );
    assert.equal(response.status,409);
    assert.equal((await response.json()).error,"CRYPTO_DEVICE_APPROVAL_REQUIRED");
  } finally { f.sqlite.close(); }
});

test("V2 conversation endpoints fail closed for group conversations", async () => {
  const f=makeDatabase();
  try {
    f.sqlite.prepare("INSERT INTO users (id,user_id) VALUES (?,?)").run("charlie-internal","charlie_01");
    f.sqlite.prepare("INSERT INTO conversation_members (conversation_id,user_id) VALUES (?,?)").run(f.conversation,"charlie-internal");
    const response=await registerSession(f,"group-conversation-session-01");
    assert.equal(response.status,404);
    assert.equal((await response.json()).error,"CONVERSATION_NOT_FOUND");
  } finally { f.sqlite.close(); }
});

test("SQLite inbox ACK deletes only the authenticated device's selected events", async () => {
  const f=makeDatabase();
  try {
    f.sqlite.prepare("INSERT INTO crypto_to_device_inbox VALUES (?,?,?,?,?,?,?,?,?,?)").run(
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",f.alice,"alice-device-0001",f.bob,f.bobAdmin,"m.key.verification.request","{}","txn-a",1,999999
    );
    f.sqlite.prepare("INSERT INTO crypto_to_device_inbox VALUES (?,?,?,?,?,?,?,?,?,?)").run(
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",f.alice,"alice-device-other",f.bob,f.bobAdmin,"m.key.verification.request","{}","txn-b",1,999999
    );
    const ack=await handleCryptoApi(
      request("/api/crypto/sync/ack","alice-device-0001",{event_ids:["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}),
      enabled(f.db), {id:f.alice,user_id:"alice_01"},
      {url:url("/api/crypto/sync/ack"),now:1000}
    );
    assert.equal(ack.status,200);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_to_device_inbox WHERE id='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'").get().count,0);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM crypto_to_device_inbox WHERE id='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'").get().count,1);
  } finally { f.sqlite.close(); }
});
