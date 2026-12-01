import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";

import { handleCryptoApi } from "../worker/crypto-api.js";

class SQLiteD1Statement {
  constructor(db, sql) { this.db = db; this.sql = sql; this.values = []; }
  bind(...values) { this.values = values; return this; }
  async first() { return this.db.sqlite.prepare(this.sql).get(...this.values) ?? null; }
  async all() { return { results: this.db.sqlite.prepare(this.sql).all(...this.values) }; }
  async run() {
    const result = this.db.sqlite.prepare(this.sql).run(...this.values);
    return { meta: { changes: Number(result.changes || 0), last_row_id: Number(result.lastInsertRowid || 0) } };
  }
}

class SQLiteD1 {
  constructor(sqlite) { this.sqlite = sqlite; }
  prepare(sql) { return new SQLiteD1Statement(this, sql); }
  async batch(statements) {
    this.sqlite.exec("BEGIN IMMEDIATE");
    try {
      const results = [];
      for (const statement of statements) results.push(await statement.run());
      this.sqlite.exec("COMMIT");
      return results;
    } catch (error) {
      this.sqlite.exec("ROLLBACK");
      throw error;
    }
  }
}

function makeDatabase() {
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
      created_at INTEGER NOT NULL, claimed_at INTEGER, claimed_by_user_id TEXT, claimed_by_device_id TEXT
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
    CREATE TABLE crypto_used_megolm_sessions (
      conversation_id TEXT NOT NULL, sender_user_id TEXT NOT NULL, sender_device_id TEXT NOT NULL,
      session_id TEXT NOT NULL, message_id TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL,
      PRIMARY KEY(sender_user_id, sender_device_id, session_id)
    ) WITHOUT ROWID;
  `);
  const migration = readFileSync(new URL("../database/d1-migrations/0023_crypto_revocation_epochs.sql", import.meta.url), "utf8");
  sqlite.exec(migration);
  const db = new SQLiteD1(sqlite);
  const conversation = "11111111-1111-4111-8111-111111111111";
  const alice = "alice-internal";
  const bob = "bob-internal";
  const curveKey = "A".repeat(43);
  sqlite.prepare("INSERT INTO users (id,user_id) VALUES (?,?)").run(alice,"alice_01");
  sqlite.prepare("INSERT INTO users (id,user_id) VALUES (?,?)").run(bob,"bob_01");
  sqlite.prepare("INSERT INTO conversations (id) VALUES (?)").run(conversation);
  sqlite.prepare("INSERT INTO conversation_members (conversation_id,user_id) VALUES (?,?), (?,?)").run(conversation,alice,conversation,bob);
  sqlite.prepare("INSERT INTO verified_contact_pairs (user_a_id,user_b_id) VALUES (?,?)").run(alice,bob);
  sqlite.prepare("INSERT INTO conversation_crypto_modes (conversation_id,protocol_version,enabled_at) VALUES (?,2,1)").run(conversation);
  const deviceKeys = id => JSON.stringify({ keys: { ["curve25519:"+id]: curveKey } });
  for (const [user,device] of [
    [alice,"alice-device-0001"],
    [bob,"bob-admin-device-01"],
    [bob,"bob-revoked-device"]
  ]) {
    sqlite.prepare("INSERT INTO crypto_devices (user_id,device_id,device_keys_json,created_at,updated_at,last_seen_at,revoked_at) VALUES (?,?,?,?,?,?,NULL)")
      .run(user,device,deviceKeys(device),1,1,1);
  }
  return { db, sqlite, conversation, alice, bob, aliceDevice:"alice-device-0001", bobAdmin:"bob-admin-device-01", bobRevoked:"bob-revoked-device", curveKey };
}

const enabled = db => ({ DB: db, SECURECHAT_CRYPTO_V2_ENABLED: "true" });
const url = path => new URL("https://securechat.invalid"+path);
const request = (path, device, body, method="POST") => new Request("https://securechat.invalid"+path, {
  method, headers: { "Content-Type":"application/json", "X-SecureChat-Device":device }, body: body === undefined ? undefined : JSON.stringify(body)
});

async function registerSession(f, sessionId) {
  return handleCryptoApi(
    request("/api/crypto/conversations/"+f.conversation+"/sessions",f.aliceDevice,{session_id:sessionId}),
    enabled(f.db), {id:f.alice,user_id:"alice_01"},
    {url:url("/api/crypto/conversations/"+f.conversation+"/sessions"),now:1000}
  );
}
async function sendMessage(f, sessionId) {
  return handleCryptoApi(
    request("/api/crypto/conversations/"+f.conversation+"/messages",f.aliceDevice,{
      encrypted_event:{algorithm:"m.megolm.v1.aes-sha2",ciphertext:"A".repeat(96),session_id:sessionId,sender_key:f.curveKey,device_id:f.aliceDevice}
    }),
    enabled(f.db), {id:f.alice,user_id:"alice_01"},
    {url:url("/api/crypto/conversations/"+f.conversation+"/messages"),now:1002}
  );
}
async function deliverRoomKey(f, sessionId) {
  return handleCryptoApi(
    request("/api/crypto/to-device",f.aliceDevice,{
      event_type:"m.room.encrypted",transaction_id:"room-key-delivery-"+sessionId,
      room_session:{conversation_id:f.conversation,session_id:sessionId},
      messages:{"@bob_01:securechat.invalid":{"bob-admin-device-01":{ciphertext:"olm-wrapped-room-key"}}}
    }),
    enabled(f.db), {id:f.alice,user_id:"alice_01"},
    {url:url("/api/crypto/to-device"),now:1001}
  );
}

test("real SQLite SQL linearizes revoke against room-key delivery and Megolm sends", async () => {
  const f=makeDatabase();
  try {
    const registered=await registerSession(f,"meg-session-old-0001");
    assert.equal(registered.status,200);
    assert.equal((await registered.json()).epoch,1);
    const delivered=await deliverRoomKey(f,"meg-session-old-0001");
    assert.equal(delivered.status,200);
    assert.equal((await delivered.json()).queued,1);

    const revoke=await handleCryptoApi(
      request("/api/crypto/devices/"+f.bobRevoked+"/revoke",f.bobAdmin,{}),
      enabled(f.db), {id:f.bob,user_id:"bob_01"},
      {url:url("/api/crypto/devices/"+f.bobRevoked+"/revoke"),now:2000}
    );
    assert.equal(revoke.status,200);
    assert.equal(f.sqlite.prepare("SELECT epoch FROM crypto_conversation_epochs WHERE conversation_id=?").get(f.conversation).epoch,2);

    const staleDelivery=await deliverRoomKey(f,"meg-session-old-0001");
    assert.equal(staleDelivery.status,409);
    assert.equal((await staleDelivery.json()).error,"CRYPTO_MEGOLM_SESSION_STALE");
    const staleSend=await sendMessage(f,"meg-session-old-0001");
    assert.equal(staleSend.status,409);
    assert.equal((await staleSend.json()).error,"CRYPTO_MEGOLM_SESSION_STALE_OR_REUSED");
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM encrypted_messages").get().count,0);

    const next=await registerSession(f,"meg-session-new-0002");
    assert.equal(next.status,200);
    assert.equal((await next.json()).epoch,2);
    assert.equal((await deliverRoomKey(f,"meg-session-new-0002")).status,200);
    assert.equal((await sendMessage(f,"meg-session-new-0002")).status,201);
    assert.equal(f.sqlite.prepare("SELECT COUNT(*) AS count FROM encrypted_messages").get().count,1);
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
