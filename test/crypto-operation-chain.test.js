import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import {
  acceptOperationChain, canonicalOperationBytes,
  decodeOperationSignature, encodeOperationSignature
} from "../worker/crypto-operation-chain.js";

globalThis.crypto ??= webcrypto;
const randomHash = () => Buffer.from(webcrypto.getRandomValues(new Uint8Array(32))).toString("base64url");

function makeDb() {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec("CREATE TABLE crypto_operation_chains (chain_id TEXT PRIMARY KEY, generation INTEGER NOT NULL, head_index INTEGER NOT NULL, head_hash TEXT NOT NULL, status TEXT NOT NULL, updated_at INTEGER NOT NULL)");
  sqlite.prepare("INSERT INTO crypto_operation_chains VALUES (?,?,?,?,?,?)").run("chain-A", 3, 8, randomHash(), "active", 1);
  return {
    sqlite,
    prepare(sql) {
      const statement = sqlite.prepare(sql);
      let values = [];
      return {
        bind(...args) { values = args; return this; },
        async first() { return statement.get(...values) ?? null; },
        async run() { const result = statement.run(...values); return { meta: { changes: Number(result.changes) } }; }
      };
    }
  };
}
async function makeFixture() {
  const db = makeDb();
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const head = db.sqlite.prepare("SELECT * FROM crypto_operation_chains WHERE chain_id='chain-A'").get();
  const op = {
    server_id: "securechat-production-origin", chain_id: "chain-A",
    generation: 3, index: 9, prev_hash: head.head_hash, nonce: randomHash(),
    operation_type: "megolm-session-register", conversation_id: "conversation-A",
    conversation_epoch: 12, session_id: "session-A", session_key_commitment: randomHash()
  };
  const signatureBytes = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, canonicalOperationBytes(op)));
  const publicKeyBytes = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return { db, op, signatureBytes, publicKeyBytes };
}

test("accepts a valid next operation and advances only the chain head", async () => {
  const f = await makeFixture();
  const result = await acceptOperationChain(f.db, { ...f, serverId: "securechat-production-origin" });
  assert.equal(result.accepted, true);
  assert.equal(result.head_index, 9);
  assert.equal(f.db.sqlite.prepare("SELECT head_index FROM crypto_operation_chains WHERE chain_id='chain-A'").get().head_index, 9);
});

test("rejects replay of an already accepted operation", async () => {
  const f = await makeFixture();
  assert.equal((await acceptOperationChain(f.db, { ...f, serverId: "securechat-production-origin" })).accepted, true);
  assert.deepEqual(await acceptOperationChain(f.db, f), { accepted: false, reason: "CHAIN_HEAD_MISMATCH" });
});

test("rejects payload tampering, cross-generation operations, and wrong signing keys", async () => {
  const f = await makeFixture();
  assert.equal((await acceptOperationChain(f.db, { ...f, serverId: "securechat-production-origin", op: { ...f.op, session_id: "tampered" } })).reason, "INVALID_OPERATION_SIGNATURE");
  assert.equal((await acceptOperationChain(f.db, { ...f, serverId: "securechat-production-origin", op: { ...f.op, generation: 4 } })).reason, "INVALID_OPERATION_SIGNATURE");
  const other = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const otherPublic = new Uint8Array(await crypto.subtle.exportKey("raw", other.publicKey));
  assert.equal((await acceptOperationChain(f.db, { ...f, serverId: "securechat-production-origin", publicKeyBytes: otherPublic })).reason, "INVALID_OPERATION_SIGNATURE");
});

test("rejects invalid chain links and malformed operations", async () => {
  const f = await makeFixture();
  const badLink = { ...f.op, prev_hash: randomHash() };
  // A valid signature over a wrong predecessor still cannot advance the chain.
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const signed = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, canonicalOperationBytes(badLink)));
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  assert.equal((await acceptOperationChain(f.db, { ...f, serverId: "securechat-production-origin", op: badLink, signatureBytes: signed, publicKeyBytes: pub })).reason, "CHAIN_HEAD_MISMATCH");
  assert.equal((await acceptOperationChain(f.db, { ...f, serverId: "securechat-production-origin", op: { ...f.op, index: -1 } })).reason, "INVALID_OPERATION_SIGNATURE");
});

test("signature encoding round-trips and enforces Ed25519 signature length", () => {
  const signature = new Uint8Array(64).fill(7);
  assert.deepEqual(decodeOperationSignature(encodeOperationSignature(signature)), signature);
  assert.equal(decodeOperationSignature("not-base64!"), null);
  assert.throws(() => encodeOperationSignature(new Uint8Array(32)), /INVALID_SIGNATURE/);
});

test("rejects a valid signature intended for a different server audience", async () => {
  const f = await makeFixture();
  assert.deepEqual(await acceptOperationChain(f.db, { ...f, serverId: "another-server" }), {
    accepted: false, reason: "INVALID_SERVER_AUDIENCE"
  });
});

test("only one concurrent operation can advance a shared chain head", async () => {
  const f = await makeFixture();
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const op2 = { ...f.op, session_id: "session-B", nonce: randomHash() };
  const sig2 = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, canonicalOperationBytes(op2)));
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const sig1 = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, canonicalOperationBytes(f.op)));
  const args1 = { op: f.op, publicKeyBytes: pub, signatureBytes: sig1, serverId: "securechat-production-origin" };
  const args2 = { op: op2, publicKeyBytes: pub, signatureBytes: sig2, serverId: "securechat-production-origin" };
  const results = await Promise.all([
    acceptOperationChain(f.db, args1),
    acceptOperationChain(f.db, args2)
  ]);
  assert.equal(results.filter(result => result.accepted).length, 1);
  assert.equal(f.db.sqlite.prepare("SELECT head_index FROM crypto_operation_chains WHERE chain_id='chain-A'").get().head_index, 9);
});
