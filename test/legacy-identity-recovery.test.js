import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";

const read = path => readFile(new URL(path, import.meta.url), "utf8");

test("legacy identity upgrade preserves the original ECDH public key and marks the key local-only", async () => {
  const worker = await read("../worker/index.js");
  const client = await read("../public/app.js");
  assert.match(worker, /body\?\.legacyUpgrade && typeof body\.legacyUpgrade === "object"/);
  assert.match(worker, /existingKey\.identity_public_key === pub/);
  assert.match(worker, /identity_backup_version=2/);
  assert.match(worker, /legacy-local-only/);
  assert.match(worker, /Number\(existingKey\.identity_backup_version\) === 2/);
  assert.match(client, /saved\.publicKey===remote\.identityPublicKey/);
  assert.match(client, /privateKey:saved\.privateKey,publicKey:saved\.publicKey/);
  assert.match(client, /legacyLocalOnly:true/);
  assert.match(client, /api\("\/api\/keys\/legacy-challenge"/);
  assert.match(client, /function fromB64Url\(s\)/);
  assert.match(client, /fromB64Url\(challenge\.serverPublicKey\)/);
  assert.match(client, /!remote\.identitySigningPublicKey/);
  assert.match(client, /crypto\.subtle\.deriveBits\(\{name:"ECDH",public:serverPublicKey\},saved\.privateKey,256\)/);
  assert.match(worker, /identity-legacy\/verify/);
  assert.match(worker, /crypto\.subtle\.verify\("HMAC",\s*proofKey,\s*proofBytes,\s*message\)/);
  assert.match(worker, /this\.ctx\.storage\.delete\(storageKey\)/);
  assert.match(client, /IDENTITY_LEGACY_DEVICE_REQUIRED/);
});

test("legacy-local-only keys cannot be silently rotated without a portable backup", async () => {
  const worker = await read("../worker/index.js");
  const start = worker.indexOf('if (path === "/api/keys" && method === "PUT")');
  const end = worker.indexOf('if (path.startsWith("/api/keys/")', start);
  const route = worker.slice(start, end);
  assert.match(route, /identity_backup_version\) === 2/);
  assert.match(route, /IDENTITY_LEGACY_KEY_LOCKED/);
});

test("changed peer signing keys require an independently supplied exact fingerprint", async () => {
  const client = await read("../public/app.js");
  assert.match(client, /async function showPeerKeyChangeVerification/);
  assert.match(client, /別の安全な経路/);
  assert.match(client, /fingerprintsMatch\(input\.value,fingerprint\)/);
  const fingerprint = await read("../public/identity-fingerprint.js");
  assert.match(fingerprint, /actual\.length === 64 && target\.length === 64 && actual === target/);
  assert.match(client, /latest\.identitySigningPublicKey!==peer\.identitySigningPublicKey/);
  assert.match(client, /peerPins\[peerUserId\]=latest\.identitySigningPublicKey/);
  assert.match(client, /await showPeerKeyChangeVerification\(peerUserId,peer,previousSigningPublicKey\)/);
  assert.match(client, /IDENTITY_SIGNING_KEY_CHANGED/);
});


test("root-key transition never bypasses out-of-band fingerprint confirmation and uses compare-and-swap", async () => {
  const worker = await read("../worker/index.js");
  const client = await read("../public/app.js");
  const routeStart = worker.indexOf('if (path === "/api/keys" && method === "PUT")');
  const routeEnd = worker.indexOf('if (path.startsWith("/api/keys/")', routeStart);
  const route = worker.slice(routeStart, routeEnd);
  assert.match(route, /transitionFrom !== existingKey\.identity_signing_public_key/);
  assert.match(route, /verifyIdentityKeyTransition\(/);
  assert.match(route, /WHERE user_id=\? AND identity_signing_public_key=\? AND identity_public_key=\? AND COALESCE\(key_version,0\)=\? AND COALESCE\(identity_backup_version,0\)=\?/,
    "the final update must compare-and-swap the full prior identity and backup snapshot");
  const changedStart = client.indexOf("const keyChanged=");
  const changedEnd = client.indexOf("let pinsChanged=false", changedStart);
  const changed = client.slice(changedStart, changedEnd);
  assert.match(changed, /transitionValid=await crypto\.subtle\.verify/);
  assert.match(changed, /await showPeerKeyChangeVerification\(peerUserId,peer,previousSigningPublicKey\)/);
  assert.match(changed, /throw appError\(\s*"IDENTITY_SIGNING_KEY_CHANGED"/);
  assert.ok(changed.indexOf("await showPeerKeyChangeVerification") < changed.indexOf('throw appError("IDENTITY_SIGNING_KEY_CHANGED"'),
    "even a valid transition signature must stop automatic trust until the new fingerprint is checked");
  assert.match(client, /latest\.identitySigningPublicKey!==peer\.identitySigningPublicKey/);
  assert.match(client, /currentPin!==previousSigningPublicKey/);
});


test("password recovery validates the backup roots before restoring and never auto-overwrites a conflicting identity", async () => {
  const client = await read("../public/app.js");
  const start = client.indexOf("async function ensureIdentity(");
  const end = client.indexOf("async function showPeerKeyChangeVerification", start);
  const flow = client.slice(start, end);
  assert.match(flow, /decryptIdentityBackup\(remote\.backup,password\)/);
  assert.match(flow, /restored\.publicKey!==remote\.identityPublicKey/);
  assert.match(flow, /restored\.signingPublicKey!==remote\.identitySigningPublicKey/);
  assert.match(flow, /IDENTITY_BACKUP_PASSWORD_REQUIRED/);
  assert.match(flow, /IDENTITY_KEY_CONFLICT/);
  assert.match(flow, /await saveIdentity\(currentUser\.userId,record\)/);
  assert.match(flow, /IDENTITY_LEGACY_DEVICE_REQUIRED/);
});

test("root-key update SQL rejects stale concurrent rotations even when the signer is unchanged", async () => {
  const worker = await read("../worker/index.js");
  const match = worker.match(/"UPDATE user_keys SET identity_public_key=.*?COALESCE\(identity_backup_version,0\)=\?"/);
  assert.ok(match, "the route must use the full identity snapshot compare-and-swap SQL");
  const db = new DatabaseSync(":memory:");
  try {
    db.exec(`
      CREATE TABLE user_keys (
        user_id TEXT PRIMARY KEY,
        identity_public_key TEXT NOT NULL,
        signed_prekey TEXT,
        signed_prekey_signature TEXT,
        identity_signing_public_key TEXT NOT NULL,
        identity_key_signature TEXT,
        identity_transition_from TEXT,
        identity_transition_signature TEXT,
        identity_backup_version INTEGER,
        identity_backup_salt TEXT,
        identity_backup_iv TEXT,
        identity_backup_ciphertext TEXT,
        key_version INTEGER,
        updated_at INTEGER
      );
    `);
    db.prepare("INSERT INTO user_keys (user_id,identity_public_key,identity_signing_public_key,identity_backup_version,key_version) VALUES (?,?,?,?,?)")
      .run("hugo_test","old-ecdh","old-root",1,7);
    const update = db.prepare(match[0].slice(1,-1));
    const params = [
      "new-ecdh","new-ecdh","unused","new-root","new-proof",
      "old-root","old-root-signature","salt","iv","ciphertext",2000,
      "hugo_test","old-root","old-ecdh",7,1
    ];
    assert.equal(Number(update.run(...params).changes),1);
    assert.equal(Number(update.run(...params).changes),0,
      "the stale second writer must fail after the first writer changes the key version and ECDH root");
    const row=db.prepare("SELECT identity_public_key,identity_signing_public_key,key_version FROM user_keys WHERE user_id=?")
      .get("hugo_test");
    assert.equal(row.identity_public_key,"new-ecdh");
    assert.equal(row.identity_signing_public_key,"new-root");
    assert.equal(row.key_version,8);
  } finally { db.close(); }
});
