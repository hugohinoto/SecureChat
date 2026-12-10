const encoder = new TextEncoder();
const OP_DOMAIN = "SecureChat crypto operation chain:v1";
const HASH_DOMAIN = "SecureChat crypto operation hash:v1";

function isString(value, max = 256) {
  return typeof value === "string" && value.length > 0 && value.length <= max;
}
function isSafeInteger(value, min = 0) {
  return Number.isSafeInteger(value) && value >= min;
}
function decodeBase64Url(value, expectedLength) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  try {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const bytes = Uint8Array.from(atob(normalized + "=".repeat((4 - normalized.length % 4) % 4)), c => c.charCodeAt(0));
    return bytes.length === expectedLength ? bytes : null;
  } catch { return null; }
}
function encodeBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

// Fixed-position array encoding avoids ambiguous object serialization and delimiter joining.
export function canonicalOperationBytes(op) {
  return encoder.encode(JSON.stringify([
    OP_DOMAIN, op.server_id, op.chain_id, op.generation, op.index,
    op.prev_hash, op.nonce, op.operation_type, op.conversation_id,
    op.conversation_epoch, op.session_id, op.session_key_commitment
  ]));
}
export async function operationHash(op) {
  const prefix = encoder.encode(HASH_DOMAIN + "\0");
  const body = canonicalOperationBytes(op);
  const input = new Uint8Array(prefix.length + body.length);
  input.set(prefix); input.set(body, prefix.length);
  return encodeBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", input)));
}
export function validateOperationShape(op) {
  const expectedKeys = ["server_id","chain_id","generation","index","prev_hash","nonce","operation_type","conversation_id","conversation_epoch","session_id","session_key_commitment"];
  return !!op && typeof op === "object" && !Array.isArray(op) &&
    Object.keys(op).length === expectedKeys.length && expectedKeys.every(key => Object.hasOwn(op, key)) &&
    isString(op.server_id, 128) && isString(op.chain_id, 128) &&
    isSafeInteger(op.generation, 1) && isSafeInteger(op.index, 1) &&
    typeof op.prev_hash === "string" && /^[A-Za-z0-9_-]{43}$/.test(op.prev_hash) &&
    typeof op.nonce === "string" && /^[A-Za-z0-9_-]{43}$/.test(op.nonce) &&
    op.operation_type === "megolm-session-register" &&
    isString(op.conversation_id, 128) && isSafeInteger(op.conversation_epoch, 1) &&
    isString(op.session_id, 256) &&
    typeof op.session_key_commitment === "string" &&
    /^[A-Za-z0-9_-]{43}$/.test(op.session_key_commitment);
}
export async function verifyOperationSignature(op, publicKeyBytes, signatureBytes) {
  if (!validateOperationShape(op) || !(publicKeyBytes instanceof Uint8Array) ||
      publicKeyBytes.length !== 32 || !(signatureBytes instanceof Uint8Array) ||
      signatureBytes.length !== 64) return false;
  try {
    const key = await crypto.subtle.importKey("raw", publicKeyBytes, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, signatureBytes, canonicalOperationBytes(op));
  } catch { return false; }
}

// Experimental server-side head advancement. Signature verification precedes
// the state read; the final conditional UPDATE is a SQL compare-and-set.
export async function acceptOperationChain(db, { op, publicKeyBytes, signatureBytes, serverId }) {
  if (!await verifyOperationSignature(op, publicKeyBytes, signatureBytes)) {
    return { accepted: false, reason: "INVALID_OPERATION_SIGNATURE" };
  }
  if (!isString(serverId, 128) || op.server_id !== serverId) {
    return { accepted: false, reason: "INVALID_SERVER_AUDIENCE" };
  }
  const current = await db.prepare(
    "SELECT generation, head_index, head_hash, status FROM crypto_operation_chains WHERE chain_id=?"
  ).bind(op.chain_id).first();
  if (!current || current.status !== "active") return { accepted: false, reason: "CHAIN_NOT_ACTIVE" };
  if (current.generation !== op.generation) return { accepted: false, reason: "CHAIN_GENERATION_MISMATCH" };
  if (op.index !== current.head_index + 1 || op.prev_hash !== current.head_hash) {
    return { accepted: false, reason: "CHAIN_HEAD_MISMATCH" };
  }
  const nextHash = await operationHash(op);
  const result = await db.prepare(
    "UPDATE crypto_operation_chains SET head_index=?, head_hash=?, updated_at=? " +
    "WHERE chain_id=? AND generation=? AND head_index=? AND head_hash=? AND status='active'"
  ).bind(op.index, nextHash, Date.now(), op.chain_id,
    current.generation, current.head_index, current.head_hash).run();
  if (Number(result?.meta?.changes || 0) !== 1) return { accepted: false, reason: "CHAIN_HEAD_RACE" };
  return { accepted: true, head_index: op.index, head_hash: nextHash };
}
export function encodeOperationSignature(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 64) throw new TypeError("INVALID_SIGNATURE");
  return encodeBase64Url(bytes);
}
export function decodeOperationSignature(value) {
  return decodeBase64Url(value, 64);
}
