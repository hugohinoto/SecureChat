import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isSafeX25519PublicKey } from "../worker/crypto-api.js";

function base64(hex) {
  return Buffer.from(hex, "hex").toString("base64");
}

const ZERO = "00".repeat(32);
const ONE = "01" + "00".repeat(31);
const RFC7748_BASEPOINT = "09" + "00".repeat(31);
const LOW_ORDER_E0EB = "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800";

test("X25519 device-key validation rejects all-zero and low-order public keys", async () => {
  for (const vector of [ZERO, ONE, LOW_ORDER_E0EB]) {
    assert.equal(
      await isSafeX25519PublicKey(base64(vector)),
      false,
      "low-order X25519 public keys must not be accepted"
    );
  }
});

test("X25519 device-key validation accepts a valid RFC 7748 basepoint public key", async () => {
  assert.equal(await isSafeX25519PublicKey(base64(RFC7748_BASEPOINT)), true);
});

test("X25519 device-key validation accepts canonical base64url encoding", async () => {
  const pair = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const standard = Buffer.from(raw).toString("base64");
  assert.match(standard, /[+/]/, "test vector must exercise base64url character conversion");
  const encoded = standard.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  assert.equal(await isSafeX25519PublicKey(encoded), true);
});
test("X25519 device-key validation fails closed for malformed keys", async () => {
  for (const value of [null, "", "not-a-key", "A".repeat(43), base64("09")]) {
    assert.equal(await isSafeX25519PublicKey(value), false);
  }
});

test("the Matrix WASM crypto SDK stays exactly pinned and V2 remains disabled", () => {
  const packageJson = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const wrangler = JSON.parse(readFileSync(new URL("../wrangler.jsonc", import.meta.url), "utf8"));
  assert.equal(packageJson.dependencies["@matrix-org/matrix-sdk-crypto-wasm"], "19.0.1");
  assert.equal(wrangler.vars.SECURECHAT_CRYPTO_V2_ENABLED, "false");
});
