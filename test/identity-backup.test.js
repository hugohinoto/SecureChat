import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import {
  IDENTITY_BACKUP_ITERATIONS,
  encryptIdentityBackup,
  decryptIdentityBackup,
  mergeIdentityTrustPins
} from "../public/identity-backup.js";

const b64 = bytes => Buffer.from(bytes).toString("base64");
const PASSWORD = "correct horse battery staple 2026";

async function createPayload() {
  const ecdh = await webcrypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]
  );
  const signing = await webcrypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]
  );
  return {
    version: 1,
    identityPublicKey: b64(await webcrypto.subtle.exportKey("raw", ecdh.publicKey)),
    identitySigningPublicKey: b64(await webcrypto.subtle.exportKey("raw", signing.publicKey)),
    ecdhPrivateJwk: await webcrypto.subtle.exportKey("jwk", ecdh.privateKey),
    signingPrivateJwk: await webcrypto.subtle.exportKey("jwk", signing.privateKey)
  };
}

test("identity backup uses PBKDF2-SHA256 and an authenticated AES-GCM envelope", async () => {
  assert.equal(IDENTITY_BACKUP_ITERATIONS, 250000);
  const payload = await createPayload();
  const backup = await encryptIdentityBackup(payload, PASSWORD, webcrypto);
  assert.equal(backup.version, 1);
  assert.equal(Buffer.from(backup.salt, "base64").length, 16);
  assert.equal(Buffer.from(backup.iv, "base64").length, 12);
  assert.ok(Buffer.from(backup.ciphertext, "base64").length > 64);
  assert.ok(!backup.ciphertext.includes(payload.ecdhPrivateJwk.d));

  const restored = await decryptIdentityBackup(backup, PASSWORD, webcrypto);
  assert.equal(restored.publicKey, payload.identityPublicKey);
  assert.equal(restored.signingPublicKey, payload.identitySigningPublicKey);
  assert.equal(restored.backupPayload.identityPublicKey, payload.identityPublicKey);
  assert.equal(restored.privateKey.extractable, false);
  assert.equal(restored.signingPrivateKey.extractable, false);

  const peer = await webcrypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]
  );
  const originalPrivate = await webcrypto.subtle.importKey(
    "jwk", payload.ecdhPrivateJwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]
  );
  const peerSecret = await webcrypto.subtle.deriveBits(
    { name: "ECDH", public: peer.publicKey }, originalPrivate, 256
  );
  const restoredSecret = await webcrypto.subtle.deriveBits(
    { name: "ECDH", public: peer.publicKey }, restored.privateKey, 256
  );
  assert.deepEqual(Buffer.from(restoredSecret), Buffer.from(peerSecret));
});

test("identity backup rejects a wrong password and tampered ciphertext", async () => {
  const backup = await encryptIdentityBackup(await createPayload(), PASSWORD, webcrypto);
  await assert.rejects(
    () => decryptIdentityBackup(backup, "wrong password", webcrypto),
    error => error.code === "IDENTITY_BACKUP_PASSWORD_MISMATCH"
  );
  const tampered = { ...backup, ciphertext: b64(Buffer.alloc(Buffer.from(backup.ciphertext, "base64").length, 0)) };
  await assert.rejects(
    () => decryptIdentityBackup(tampered, PASSWORD, webcrypto),
    error => error.code === "IDENTITY_BACKUP_PASSWORD_MISMATCH"
  );
});

test("identity backup rejects malformed envelopes", async () => {
  await assert.rejects(
    () => decryptIdentityBackup({ version: 1, salt: "bad", iv: "bad", ciphertext: "bad" }, PASSWORD, webcrypto),
    error => error.code === "IDENTITY_BACKUP_PASSWORD_MISMATCH"
  );
});


test("identity recovery never silently rotates a non-exportable local root key to create a backup", async () => {
  const app = await (await import("node:fs/promises")).readFile(
    new URL("../public/app.js", import.meta.url), "utf8"
  );
  const guardStart = app.indexOf("saved.publicKey===remote.identityPublicKey", app.indexOf("async function ensureIdentity"));
  const guardEnd = app.indexOf("if(remote.identityRegistered && !saved?.privateKey)", guardStart);
  assert.ok(guardStart > 0 && guardEnd > guardStart);
  const guard = app.slice(guardStart, guardEnd);
  assert.match(guard, /saved.signingPublicKey===remote.identitySigningPublicKey/);
  assert.match(guard, /setIdentityRecord\(saved\)/);
  assert.match(guard, /Do not silently rotate it/);
});


test("portable identity backups preserve peer trust pins and only restore verified pins that still match", async () => {
  const payload = await createPayload();
  const peerA = b64(await webcrypto.subtle.exportKey("raw",
    (await webcrypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"])).publicKey));
  const peerB = b64(await webcrypto.subtle.exportKey("raw",
    (await webcrypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"])).publicKey));
  payload.peerPins = { alice_02: peerA, bob_03: peerB };
  payload.verifiedPeerPins = { alice_02: peerA, bob_03: peerB };
  const backup = await encryptIdentityBackup(payload, PASSWORD, webcrypto);
  const restored = await decryptIdentityBackup(backup, PASSWORD, webcrypto);
  assert.deepEqual(restored.backupPayload.verifiedPeerIds,["alice_02","bob_03"]);
  const trust = mergeIdentityTrustPins(restored.backupPayload, {});
  assert.deepEqual(trust.peerPins, payload.peerPins);
  assert.deepEqual(trust.verifiedPeerPins, payload.verifiedPeerPins);
});

test("local trust pins override stale backup pins but lose verified status until re-confirmed", () => {
  const backupKey = b64(Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 1)]));
  const localKey = b64(Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 2)]));
  const trust = mergeIdentityTrustPins(
    {peerPins:{alice_02:backupKey},verifiedPeerPins:{alice_02:backupKey}},
    {peerPins:{alice_02:localKey},verifiedPeerPins:{alice_02:backupKey}}
  );
  assert.equal(trust.peerPins.alice_02,localKey);
  assert.equal(trust.verifiedPeerPins.alice_02,undefined);
});

test("portable trust backup rejects malformed or oversized pin maps without truncating them", () => {
  assert.throws(
    () => mergeIdentityTrustPins({peerPins:{bad_user:"not-a-key"}},{}),
    /IDENTITY_BACKUP_TRUST_INVALID/
  );
  const many = Object.fromEntries(Array.from({length:65},(_,i)=>[
    "peer_"+String(i).padStart(3,"0"),
    b64(Buffer.concat([Buffer.from([4]),Buffer.alloc(64,i%255)]))
  ]));
  assert.throws(
    () => mergeIdentityTrustPins({peerPins:many},{}),
    /IDENTITY_BACKUP_TRUST_LIMIT/
  );
});

test("restored backup refreshes trust metadata using the same root key, not a silent root rotation", async () => {
  const app = await (await import("node:fs/promises")).readFile(
    new URL("../public/app.js", import.meta.url), "utf8"
  );
  assert.match(app,/async function restorePortableIdentity\(remote,password,saved\)/);
  assert.match(app,/const trust=mergeIdentityTrustPins\(restored\.backupPayload,saved\|\|\{\}\)/);
  assert.match(app,/identityPublicKey:remote\.identityPublicKey/);
  assert.match(app,/identitySigningPublicKey:remote\.identitySigningPublicKey/);
  assert.match(app,/identityBackup:refreshedBackup/);
  assert.match(app,/if\(trustChanged\)/);
});


test("identity backup rejects private JWKs that do not match the signed public identity", async () => {
  const payload = await createPayload();
  const other = await webcrypto.subtle.generateKey(
    {name:"ECDH",namedCurve:"P-256"},true,["deriveBits"]
  );
  payload.ecdhPrivateJwk = await webcrypto.subtle.exportKey("jwk",other.privateKey);
  const backup = await encryptIdentityBackup(payload,PASSWORD,webcrypto);
  await assert.rejects(
    () => decryptIdentityBackup(backup,PASSWORD,webcrypto),
    error => error.code === "IDENTITY_BACKUP_PASSWORD_MISMATCH"
  );
});
