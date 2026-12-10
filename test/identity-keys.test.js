import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { identityKeyProofMessage, identityKeyTransitionMessage, verifyIdentityKeyProof, verifyIdentityKeyTransition } from "../worker/identity-keys.js";
import { decryptIdentityBackup, encryptIdentityBackup } from "../public/identity-backup.js";

const b64 = (bytes) => Buffer.from(bytes).toString("base64");

test("verifies an ECDSA proof binding an account ID to its ECDH identity key", async () => {
  const ecdh = await webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const signing = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const identityPublicKey = b64(await webcrypto.subtle.exportKey("raw", ecdh.publicKey));
  const identitySigningPublicKey = b64(await webcrypto.subtle.exportKey("raw", signing.publicKey));
  const signature = b64(await webcrypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signing.privateKey, identityKeyProofMessage("hugo_test", identityPublicKey)));
  const proof = { userId: "hugo_test", identityPublicKey, identitySigningPublicKey, identityKeySignature: signature };
  assert.equal(await verifyIdentityKeyProof(proof), true);
  assert.equal(await verifyIdentityKeyProof({ ...proof, userId: "another_user" }), false);
  assert.equal(await verifyIdentityKeyProof({ ...proof, identityPublicKey: b64(new Uint8Array(65).fill(4)) }), false);
  assert.equal(await verifyIdentityKeyProof({ ...proof, identityKeySignature: b64(new Uint8Array(64)) }), false);
});

test("rejects malformed proof input without throwing", async () => {
  assert.equal(await verifyIdentityKeyProof({ userId: "invalid id", identityPublicKey: "", identitySigningPublicKey: "", identityKeySignature: "" }), false);
});


test("verifies a key rotation signed by the previous account identity", async () => {
  const previous = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const nextEcdh = await webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const nextSigning = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const previousSigningPublicKey = b64(await webcrypto.subtle.exportKey("raw", previous.publicKey));
  const identityPublicKey = b64(await webcrypto.subtle.exportKey("raw", nextEcdh.publicKey));
  const identitySigningPublicKey = b64(await webcrypto.subtle.exportKey("raw", nextSigning.publicKey));
  const message = identityKeyTransitionMessage("hugo_test", previousSigningPublicKey, identityPublicKey, identitySigningPublicKey);
  const identityTransitionSignature = b64(await webcrypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, previous.privateKey, message
  ));
  const transition = {
    userId: "hugo_test",
    previousSigningPublicKey,
    identityPublicKey,
    identitySigningPublicKey,
    identityTransitionSignature
  };
  assert.equal(await verifyIdentityKeyTransition(transition), true);
  assert.equal(await verifyIdentityKeyTransition({ ...transition, userId: "another_user" }), false);
  assert.equal(await verifyIdentityKeyTransition({ ...transition, identityPublicKey: b64(new Uint8Array(65).fill(4)) }), false);
});


test("account root-key rotations are bound to the account, previous root, and both replacement public keys", async () => {
  const rootA = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const rootB = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const rootC = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const ecdhB = await webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const ecdhC = await webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const rootAPublic = b64(await webcrypto.subtle.exportKey("raw", rootA.publicKey));
  const rootBPublic = b64(await webcrypto.subtle.exportKey("raw", rootB.publicKey));
  const rootCPublic = b64(await webcrypto.subtle.exportKey("raw", rootC.publicKey));
  const ecdhBPublic = b64(await webcrypto.subtle.exportKey("raw", ecdhB.publicKey));
  const ecdhCPublic = b64(await webcrypto.subtle.exportKey("raw", ecdhC.publicKey));

  const firstMessage = identityKeyTransitionMessage("hugo_test", rootAPublic, ecdhBPublic, rootBPublic);
  const firstSignature = b64(await webcrypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, rootA.privateKey, firstMessage
  ));
  const first = {
    userId: "hugo_test",
    previousSigningPublicKey: rootAPublic,
    identityPublicKey: ecdhBPublic,
    identitySigningPublicKey: rootBPublic,
    identityTransitionSignature: firstSignature
  };
  assert.equal(await verifyIdentityKeyTransition(first), true);
  assert.equal(await verifyIdentityKeyTransition({ ...first, previousSigningPublicKey: rootCPublic }), false);
  assert.equal(await verifyIdentityKeyTransition({ ...first, userId: "other_user" }), false);
  assert.equal(await verifyIdentityKeyTransition({ ...first, identityPublicKey: ecdhCPublic }), false);
  assert.equal(await verifyIdentityKeyTransition({ ...first, identitySigningPublicKey: rootCPublic }), false);
  assert.equal(await verifyIdentityKeyTransition({ ...first, identityTransitionSignature: b64(new Uint8Array(64)) }), false);

  const secondMessage = identityKeyTransitionMessage("hugo_test", rootBPublic, ecdhCPublic, rootCPublic);
  const secondSignature = b64(await webcrypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, rootB.privateKey, secondMessage
  ));
  const second = {
    userId: "hugo_test",
    previousSigningPublicKey: rootBPublic,
    identityPublicKey: ecdhCPublic,
    identitySigningPublicKey: rootCPublic,
    identityTransitionSignature: secondSignature
  };
  assert.equal(await verifyIdentityKeyTransition(second), true);
  assert.equal(await verifyIdentityKeyTransition({ ...second, previousSigningPublicKey: rootAPublic }), false,
    "a transition signed by the current root must not be replayable as a transition from an older root");
});


async function makeIdentityBackupPayload() {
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

test("encrypted identity backup restores matching ECDH and signing private keys", async () => {
  const payload = await makeIdentityBackupPayload();
  const backup = await encryptIdentityBackup(payload, "correct horse battery staple", webcrypto);
  const restored = await decryptIdentityBackup(backup, "correct horse battery staple", webcrypto);
  assert.equal(restored.publicKey, payload.identityPublicKey);
  assert.equal(restored.signingPublicKey, payload.identitySigningPublicKey);
  const challenge = new TextEncoder().encode("identity backup restore proof");
  const signature = await webcrypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, restored.signingPrivateKey, challenge
  );
  const verifyKey = await webcrypto.subtle.importKey(
    "raw", Buffer.from(payload.identitySigningPublicKey, "base64"),
    { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]
  );
  assert.equal(await webcrypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" }, verifyKey, signature, challenge
  ), true);
});

test("encrypted identity backup rejects private keys that do not match the account public roots", async () => {
  const payload = await makeIdentityBackupPayload();
  const other = await makeIdentityBackupPayload();
  for (const mismatched of [
    { ...payload, ecdhPrivateJwk: other.ecdhPrivateJwk },
    { ...payload, signingPrivateJwk: other.signingPrivateJwk }
  ]) {
    const backup = await encryptIdentityBackup(mismatched, "correct horse battery staple", webcrypto);
    await assert.rejects(
      decryptIdentityBackup(backup, "correct horse battery staple", webcrypto),
      error => error.code === "IDENTITY_BACKUP_PASSWORD_MISMATCH"
    );
  }
});

test("encrypted identity backup rejects wrong passwords and ciphertext tampering", async () => {
  const payload = await makeIdentityBackupPayload();
  const backup = await encryptIdentityBackup(payload, "correct horse battery staple", webcrypto);
  await assert.rejects(
    decryptIdentityBackup(backup, "incorrect password", webcrypto),
    error => error.code === "IDENTITY_BACKUP_PASSWORD_MISMATCH"
  );
  const bytes = Buffer.from(backup.ciphertext, "base64");
  bytes[bytes.length - 1] ^= 1;
  await assert.rejects(
    decryptIdentityBackup({ ...backup, ciphertext: bytes.toString("base64") },
      "correct horse battery staple", webcrypto),
    error => error.code === "IDENTITY_BACKUP_PASSWORD_MISMATCH"
  );
});
