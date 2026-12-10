import { readBoundedRequestText } from "./request-body.js";
import { sendPushToUser } from "./web-push.js";

const MATRIX_SERVER_NAME = "securechat.invalid";
const MAX_JSON_BODY = 256 * 1024;
const MAX_TO_DEVICE_EVENTS = 100;
const TO_DEVICE_TTL_MS = 60 * 60 * 1000;
const MAX_PENDING_TO_DEVICE_PER_DEVICE = 500;
const MAX_PENDING_TO_DEVICE_PER_USER = 2000;
const MAX_PENDING_MEGOLM_REGISTRATIONS_PER_DEVICE = 100;
const DEVICE_RECOVERY_REAUTH_MS = 15 * 60 * 1000;
const encoder = new TextEncoder();

function json(data, status = 200) {
  return Response.json(data, { status, headers: { "Cache-Control": "no-store" } });
}

async function readBody(request) {
  const raw = await readBoundedRequestText(request, MAX_JSON_BODY);
  try {
    const value = JSON.parse(raw);
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error();
    return value;
  } catch {
    throw new Error("INVALID_JSON");
  }
}

function matrixUserId(userId) {
  return "@" + userId + ":" + MATRIX_SERVER_NAME;
}

function parseMatrixUserId(value) {
  if (typeof value !== "string") return null;
  const match = value.match(/^@([a-z0-9_]{3,32}):securechat\.invalid$/);
  return match ? match[1] : null;
}

function orderedPair(a, b) {
  return a < b ? [a, b] : [b, a];
}

function validDeviceId(value) {
  return typeof value === "string" && /^[A-Za-z0-9._=-]{8,64}$/.test(value);
}

function decodeBase64(value, min = 1, max = 4096) {
  if (typeof value !== "string" || value.length > max ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return null;
  try {
    const bytes = Uint8Array.from(atob(value), char => char.charCodeAt(0));
    return bytes.length >= min ? bytes : null;
  } catch {
    return null;
  }
}

function deviceAuthorizationMessage(userId, deviceId, curve25519Key, ed25519Key) {
  return encoder.encode(
    "SecureChat device authorization:v2\n" +
    matrixUserId(userId) + "\n" + deviceId + "\n" +
    curve25519Key + "\n" + ed25519Key
  );
}

// Validate an untrusted X25519 public key by performing a throwaway
// Diffie-Hellman operation with a fresh ephemeral private key. RFC 7748
// low-order inputs produce an all-zero shared secret; implementations must
// reject that result. If X25519 is unavailable or validation errors, fail closed.
// This is a defense-in-depth all-zero check, not a proof that a point is
// torsion-free; the pinned vodozemac implementation still needs independent review.
export async function isSafeX25519PublicKey(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/_-]{43}=?$/.test(value)) return false;
  let publicBytes;
  try {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
    publicBytes = Uint8Array.from(atob(padded), char => char.charCodeAt(0));
  } catch {
    return false;
  }
  if (publicBytes.length !== 32) return false;

  try {
    const ephemeral = await crypto.subtle.generateKey(
      { name: "X25519" },
      false,
      ["deriveBits"]
    );
    const peerPublicKey = await crypto.subtle.importKey(
      "raw",
      publicBytes,
      { name: "X25519" },
      false,
      []
    );
    const sharedSecret = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "X25519", public: peerPublicKey },
      ephemeral.privateKey,
      256
    ));
    let nonZero = 0;
    for (const byte of sharedSecret) nonZero |= byte;
    return nonZero !== 0;
  } catch {
    return false;
  }
}

async function verifyDeviceAuthorization(env, userId, deviceId, deviceKeys, signature) {
  if (!deviceKeys || typeof deviceKeys !== "object" ||
      deviceKeys.user_id !== matrixUserId(userId) ||
      deviceKeys.device_id !== deviceId ||
      !deviceKeys.keys || typeof deviceKeys.keys !== "object") return false;
  const curve25519Key = deviceKeys.keys["curve25519:" + deviceId];
  const ed25519Key = deviceKeys.keys["ed25519:" + deviceId];
  if (typeof curve25519Key !== "string" || typeof ed25519Key !== "string" ||
      !/^[A-Za-z0-9+/_-]{43}=?$/.test(curve25519Key) ||
      !/^[A-Za-z0-9+/_-]{43}=?$/.test(ed25519Key)) return false;
  if (!await isSafeX25519PublicKey(curve25519Key)) return false;
  const signatureBytes = decodeBase64(signature, 64, 128);
  if (!signatureBytes) return false;
  const row = await env.DB.prepare(
    "SELECT identity_signing_public_key FROM user_keys WHERE user_id=(SELECT id FROM users WHERE user_id=?)"
  ).bind(userId).first();
  if (typeof row?.identity_signing_public_key !== "string") return false;
  let publicBytes;
  try {
    const normalized = row.identity_signing_public_key.replace(/-/g, "+").replace(/_/g, "/");
    publicBytes = Uint8Array.from(atob(normalized + "=".repeat((4 - normalized.length % 4) % 4)), c => c.charCodeAt(0));
    const key = await crypto.subtle.importKey("raw", publicBytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      signatureBytes,
      deviceAuthorizationMessage(userId, deviceId, curve25519Key, ed25519Key)
    );
  } catch {
    return false;
  }
}

export function deviceAuthTokenMessage(userId, deviceId, token) {
  return new TextEncoder().encode("SecureChat device-auth v1\\n" + userId + "\\n" + deviceId + "\\n" + token);
}

async function hashDeviceAuthToken(token) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
  return Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
}

function constantTimeStringEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string" || left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index++) difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return difference === 0;
}

async function verifyDeviceAuthTokenSignature(userId, deviceId, deviceKeys, token, signature) {
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(token)) return false;
  const ed25519Key = deviceKeys?.keys?.["ed25519:" + deviceId];
  const publicBytes = decodeBase64(ed25519Key, 32, 64);
  const signatureBytes = decodeBase64(signature, 64, 128);
  if (!publicBytes || !signatureBytes) return false;
  try {
    const key = await crypto.subtle.importKey("raw", publicBytes, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      signatureBytes,
      deviceAuthTokenMessage(userId, deviceId, token)
    );
  } catch {
    return false;
  }
}

async function authorizedContact(env, callerId, targetUserId) {
  const target = await env.DB.prepare("SELECT id FROM users WHERE user_id=?").bind(targetUserId).first();
  if (!target) return null;
  if (target.id === callerId) return target;
  const [a, b] = orderedPair(callerId, target.id);
  const contact = await env.DB.prepare(
    "SELECT 1 AS ok FROM verified_contact_pairs WHERE user_a_id=? AND user_b_id=?"
  ).bind(a, b).first();
  return contact ? target : null;
}

async function requireDevice(env, userId, deviceId, now, request) {
  if (!validDeviceId(deviceId)) return null;
  const token = request?.headers?.get("X-SecureChat-Device-Token") || "";
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const tokenHash = await hashDeviceAuthToken(token);
  const row = await env.DB.prepare(
    "SELECT device_id, device_keys_json, approved_at, device_auth_token_hash FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL"
  ).bind(userId, deviceId).first();
  if (!row || !constantTimeStringEqual(row.device_auth_token_hash, tokenHash)) return null;
  await env.DB.prepare(
    "UPDATE crypto_devices SET last_seen_at=? WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND device_auth_token_hash=?"
  ).bind(now, userId, deviceId, tokenHash).run();
  return row;
}

function requestDeviceId(request) {
  return request.headers.get("X-SecureChat-Device") || "";
}

function requestDeviceAuthToken(request) {
  return request.headers.get("X-SecureChat-Device-Token") || "";
}

function validJsonObject(value, max = 16000) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  try { return JSON.stringify(value).length <= max; } catch { return false; }
}

async function uploadKeys(request, env, session, now) {
  const deviceId = requestDeviceId(request);
  if (!validDeviceId(deviceId)) return json({ error: "CRYPTO_DEVICE_REQUIRED" }, 400);
  let body;
  try { body = await readBody(request); } catch (error) { return json({ error: error.message }, 400); }
  const deviceKeys = body.device_keys;
  const accountSignature = body.account_authorization_signature;
  let device = await env.DB.prepare(
    "SELECT device_keys_json, account_authorization_signature, revoked_at, approved_at, device_auth_token_hash FROM crypto_devices WHERE user_id=? AND device_id=?"
  ).bind(session.id, deviceId).first();

  const deviceAuthToken = requestDeviceAuthToken(request);
  const deviceAuthSignature = body.device_auth_signature;
  let authDeviceKeys = deviceKeys;
  if (device?.device_keys_json) {
    try { authDeviceKeys = JSON.parse(device.device_keys_json); } catch { return json({ error: "CRYPTO_DEVICE_CORRUPT" }, 503); }
  }
  if (!/^[A-Za-z0-9_-]{43}$/.test(deviceAuthToken) ||
      requestDeviceAuthToken(request) !== deviceAuthToken ||
      !await verifyDeviceAuthTokenSignature(session.user_id, deviceId, authDeviceKeys, deviceAuthToken, deviceAuthSignature)) {
    return json({ error: "CRYPTO_DEVICE_AUTH_TOKEN_INVALID" }, 401);
  }
  const deviceAuthTokenHash = await hashDeviceAuthToken(deviceAuthToken);
  if (device?.device_auth_token_hash && !constantTimeStringEqual(device.device_auth_token_hash, deviceAuthTokenHash)) {
    return json({ error: "CRYPTO_DEVICE_AUTH_TOKEN_MISMATCH" }, 401);
  }

  if (deviceKeys !== undefined) {
    if (!validJsonObject(deviceKeys, 16000) ||
        deviceKeys.user_id !== matrixUserId(session.user_id) ||
        deviceKeys.device_id !== deviceId ||
        !Array.isArray(deviceKeys.algorithms) ||
        !deviceKeys.algorithms.includes("m.olm.v1.curve25519-aes-sha2") ||
        !deviceKeys.algorithms.includes("m.megolm.v1.aes-sha2") ||
        typeof accountSignature !== "string" ||
        !await verifyDeviceAuthorization(env, session.user_id, deviceId, deviceKeys, accountSignature)) {
      return json({ error: "CRYPTO_DEVICE_AUTHORIZATION_INVALID" }, 400);
    }
    if (device?.revoked_at) return json({ error: "CRYPTO_DEVICE_REVOKED" }, 409);
    if (device) {
      let previous;
      try { previous = JSON.parse(device.device_keys_json); } catch { return json({ error: "CRYPTO_DEVICE_CORRUPT" }, 503); }
      const previousCurve = previous?.keys?.["curve25519:" + deviceId];
      const previousEd = previous?.keys?.["ed25519:" + deviceId];
      const nextCurve = deviceKeys.keys?.["curve25519:" + deviceId];
      const nextEd = deviceKeys.keys?.["ed25519:" + deviceId];
      if (previousCurve !== nextCurve || previousEd !== nextEd ||
          device.account_authorization_signature !== accountSignature) {
        return json({ error: "CRYPTO_DEVICE_KEY_CHANGED", message: "端末IDに結び付いた公開鍵が変わっています。既存端末を失効し、新しい端末IDで登録してください。" }, 409);
      }
    } else {
      const approvedDevice = await env.DB.prepare(
        "SELECT 1 AS ok FROM crypto_devices WHERE user_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL LIMIT 1"
      ).bind(session.id).first();
      const sessionCreatedAt = Number(session.created_at);
      const recentLogin = Number.isSafeInteger(sessionCreatedAt) &&
        sessionCreatedAt <= now && now - sessionCreatedAt <= DEVICE_RECOVERY_REAUTH_MS;
      // A stale account cookie must not silently recover a new device after
      // the last trusted device was revoked. Require a fresh password login
      // for this recovery-only bootstrap; the INSERT still makes the winner
      // selection atomic when two fresh devices register concurrently.
      if (!approvedDevice && !recentLogin) {
        return json({
          error: "CRYPTO_DEVICE_RECOVERY_REAUTH_REQUIRED",
          message: "信頼済み端末が残っていません。アカウントのパスワードで再ログインしてから、この端末を登録してください。"
        }, 428);
      }
      await env.DB.prepare(
        "INSERT INTO crypto_devices (user_id, device_id, device_keys_json, account_authorization_signature, created_at, updated_at, last_seen_at, revoked_at, approved_at, approved_by_device_id, device_auth_token_hash) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, CASE WHEN ?=1 AND NOT EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL) THEN ? ELSE NULL END, NULL, ?)"
      ).bind(session.id, deviceId, JSON.stringify(deviceKeys), accountSignature, now, now, now,
        recentLogin ? 1 : 0, session.id, now, deviceAuthTokenHash).run();
    }
  } else if (!device || device.revoked_at) {
    return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);
  } else {
    await env.DB.prepare(
      "UPDATE crypto_devices SET updated_at=?, last_seen_at=? WHERE user_id=? AND device_id=? AND revoked_at IS NULL"
    ).bind(now, now, session.id, deviceId).run();
  }

  if (device && !device.device_auth_token_hash) {
    await env.DB.prepare(
      "UPDATE crypto_devices SET device_auth_token_hash=? WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND device_auth_token_hash IS NULL"
    ).bind(deviceAuthTokenHash, session.id, deviceId).run();
  }

  const deviceRow = await env.DB.prepare(
    "SELECT approved_at, device_auth_token_hash FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL"
  ).bind(session.id, deviceId).first();
  if (!deviceRow || !constantTimeStringEqual(deviceRow.device_auth_token_hash, deviceAuthTokenHash)) {
    return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);
  }

  const oneTimeKeys = body.one_time_keys || {};
  const fallbackKeys = body.fallback_keys || {};
  if (!validJsonObject(oneTimeKeys, 16000) || !validJsonObject(fallbackKeys, 16000)) {
    return json({ error: "CRYPTO_KEYS_INVALID" }, 400);
  }
  const inserts = [];
  if (Object.keys(fallbackKeys).length) {
    inserts.push(env.DB.prepare(
      "DELETE FROM crypto_one_time_keys WHERE user_id=? AND device_id=? AND is_fallback=1 AND EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND device_auth_token_hash=?)"
    ).bind(session.id, deviceId, session.id, deviceId, deviceAuthTokenHash));
  }
  for (const [keyId, keyObject] of Object.entries({ ...oneTimeKeys, ...fallbackKeys })) {
    const isFallback = Object.hasOwn(fallbackKeys, keyId) ? 1 : 0;
    const separator = keyId.indexOf(":");
    if (separator < 1 || keyId.length > 160 ||
        !["signed_curve25519"].includes(keyId.slice(0, separator)) ||
        !validJsonObject(keyObject, 4096) ||
        typeof keyObject.key !== "string" || !/^[A-Za-z0-9+/_-]{43}=?$/.test(keyObject.key) ||
        !validJsonObject(keyObject.signatures || {}, 2048)) {
      return json({ error: "CRYPTO_ONE_TIME_KEY_INVALID" }, 400);
    }
    inserts.push(env.DB.prepare(
      "INSERT OR IGNORE INTO crypto_one_time_keys (id, user_id, device_id, key_id, algorithm, key_json, is_fallback, created_at, claimed_at, claimed_by_user_id, claimed_by_device_id) SELECT ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL WHERE EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND device_auth_token_hash=?)"
    ).bind(crypto.randomUUID(), session.id, deviceId, keyId, keyId.slice(0, separator), JSON.stringify(keyObject), isFallback, now,
      session.id, deviceId, deviceAuthTokenHash));
  }
  if (inserts.length) await env.DB.batch(inserts);
  const currentDeviceRow = await env.DB.prepare(
    "SELECT approved_at, device_auth_token_hash FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL"
  ).bind(session.id, deviceId).first();
  if (!currentDeviceRow || !constantTimeStringEqual(currentDeviceRow.device_auth_token_hash, deviceAuthTokenHash)) {
    return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);
  }
  const [count, fallback] = await Promise.all([
    env.DB.prepare(
      "SELECT COUNT(*) AS count FROM crypto_one_time_keys WHERE user_id=? AND device_id=? AND algorithm='signed_curve25519' AND is_fallback=0 AND claimed_at IS NULL"
    ).bind(session.id, deviceId).first(),
    env.DB.prepare(
      "SELECT COUNT(*) AS count FROM crypto_one_time_keys WHERE user_id=? AND device_id=? AND algorithm='signed_curve25519' AND is_fallback=1 AND claimed_at IS NULL"
    ).bind(session.id, deviceId).first()
  ]);
  return json({
    device_auth_registered: !!currentDeviceRow.device_auth_token_hash,
    approval_required: currentDeviceRow.approved_at === null || currentDeviceRow.approved_at === undefined,
    device_approved: currentDeviceRow.approved_at !== null && currentDeviceRow.approved_at !== undefined,
    one_time_key_counts: { signed_curve25519: Number(count?.count || 0) },
    unused_fallback_key_types: Number(fallback?.count || 0) ? ["signed_curve25519"] : []
  });
}

async function queryKeys(request, env, session, now) {
  const requesterDeviceId = requestDeviceId(request);
  if (!await requireDevice(env, session.id, requesterDeviceId, now, request)) return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);
  let body;
  try { body = await readBody(request); } catch (error) { return json({ error: error.message }, 400); }
  if (!validJsonObject(body.device_keys, 8000)) return json({ error: "CRYPTO_KEYS_QUERY_INVALID" }, 400);
  const deviceKeys = {};
  const deviceAuthorizations = {};
  for (const [matrixId, requestedDeviceIds] of Object.entries(body.device_keys)) {
    const targetUserId = parseMatrixUserId(matrixId);
    if (!targetUserId || !Array.isArray(requestedDeviceIds) || requestedDeviceIds.length > 50) {
      return json({ error: "CRYPTO_KEYS_QUERY_INVALID" }, 400);
    }
    const target = await authorizedContact(env, session.id, targetUserId);
    if (!target) return json({ error: "CONTACT_PERMISSION_REQUIRED" }, 403);
    const records = await env.DB.prepare(
      "SELECT device_id, device_keys_json, account_authorization_signature FROM crypto_devices WHERE user_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL AND device_auth_token_hash IS NOT NULL"
    ).bind(target.id).all();
    const byDevice = {};
    const authorizations = {};
    for (const row of records.results || []) {
      if (requestedDeviceIds.length && !requestedDeviceIds.includes(row.device_id)) continue;
      try {
        const parsed = JSON.parse(row.device_keys_json);
        if (!await verifyDeviceAuthorization(env, targetUserId, row.device_id, parsed, row.account_authorization_signature)) continue;
        byDevice[row.device_id] = parsed;
        authorizations[row.device_id] = row.account_authorization_signature;
      } catch { /* Skip corrupt or unauthorised key records; never publish them. */ }
    }
    deviceKeys[matrixId] = byDevice;
    deviceAuthorizations[matrixId] = authorizations;
  }
  return json({ device_keys: deviceKeys, device_authorizations: deviceAuthorizations, master_keys: {}, self_signing_keys: {}, user_signing_keys: {}, failures: {} });
}

async function claimKeys(request, env, session, now) {
  const requesterDeviceId = requestDeviceId(request);
  if (!await requireDevice(env, session.id, requesterDeviceId, now, request)) return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);
  let body;
  try { body = await readBody(request); } catch (error) { return json({ error: error.message }, 400); }
  if (!validJsonObject(body.one_time_keys, 8000)) return json({ error: "CRYPTO_KEYS_CLAIM_INVALID" }, 400);
  const oneTimeKeys = {};
  for (const [matrixId, devices] of Object.entries(body.one_time_keys)) {
    const targetUserId = parseMatrixUserId(matrixId);
    if (!targetUserId || !devices || typeof devices !== "object" || Array.isArray(devices)) {
      return json({ error: "CRYPTO_KEYS_CLAIM_INVALID" }, 400);
    }
    const target = await authorizedContact(env, session.id, targetUserId);
    if (!target) return json({ error: "CONTACT_PERMISSION_REQUIRED" }, 403);
    oneTimeKeys[matrixId] = {};
    for (const [deviceId, algorithm] of Object.entries(devices)) {
      if (!validDeviceId(deviceId) || algorithm !== "signed_curve25519") continue;
      const device = await env.DB.prepare(
        "SELECT 1 AS ok FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL AND device_auth_token_hash IS NOT NULL"
      ).bind(target.id, deviceId).first();
      if (!device) continue;
      // Consume OTKs atomically. A fallback key remains reusable until it is replaced.
      let claimed = await env.DB.prepare(
        "UPDATE crypto_one_time_keys SET claimed_at=?, claimed_by_user_id=?, claimed_by_device_id=? WHERE id=(SELECT id FROM crypto_one_time_keys WHERE user_id=? AND device_id=? AND algorithm=? AND is_fallback=0 AND claimed_at IS NULL ORDER BY created_at, id LIMIT 1) AND claimed_at IS NULL AND EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL AND device_auth_token_hash IS NOT NULL) RETURNING key_id, key_json"
      ).bind(now, session.id, requesterDeviceId, target.id, deviceId, algorithm, target.id, deviceId).first();
      if (!claimed) {
        claimed = await env.DB.prepare(
          "UPDATE crypto_one_time_keys SET claimed_at=COALESCE(claimed_at, ?), claimed_by_user_id=COALESCE(claimed_by_user_id, ?), claimed_by_device_id=COALESCE(claimed_by_device_id, ?) WHERE id=(SELECT id FROM crypto_one_time_keys WHERE user_id=? AND device_id=? AND algorithm=? AND is_fallback=1 ORDER BY created_at DESC, id DESC LIMIT 1) AND EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL AND device_auth_token_hash IS NOT NULL) RETURNING key_id, key_json"
        ).bind(now, session.id, requesterDeviceId, target.id, deviceId, algorithm, target.id, deviceId).first();
      }
      if (!claimed) continue;
      let value;
      try { value = JSON.parse(claimed.key_json); } catch { continue; }
      oneTimeKeys[matrixId][deviceId] = { [claimed.key_id]: value };
    }
  }
  return json({ one_time_keys: oneTimeKeys, failures: {} });
}

const ALLOWED_TO_DEVICE_TYPES = new Set([
  "m.room.encrypted",
  "m.room_key_request",
  "m.room_key.withheld",
  "m.key.verification.request",
  "m.key.verification.ready",
  "m.key.verification.start",
  "m.key.verification.accept",
  "m.key.verification.key",
  "m.key.verification.mac",
  "m.key.verification.done",
  "m.secret.request",
  "m.secret.send"
]);

async function sendToDevice(request, env, session, now) {
  const senderDeviceId = requestDeviceId(request);
  if (!await requireDevice(env, session.id, senderDeviceId, now, request)) return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);
  let body;
  try { body = await readBody(request); } catch (error) { return json({ error: error.message }, 400); }
  const eventType = body.event_type;
  const transactionId = body.transaction_id;
  const messages = body.messages;
  const roomSession = body.room_session;
  if (typeof eventType !== "string" || !ALLOWED_TO_DEVICE_TYPES.has(eventType) ||
      typeof transactionId !== "string" || transactionId.length < 8 || transactionId.length > 128 ||
      !validJsonObject(messages, 220000)) return json({ error: "CRYPTO_TO_DEVICE_INVALID" }, 400);
  let roomSessionContext = null;
  let toDevicePurpose = body.to_device_purpose;
  if (eventType === "m.room.encrypted") {
    if (toDevicePurpose === "olm-session" && roomSession === undefined) {
      // Olm pre-key/ratchet establishment is not a Megolm room-key share.
      // The client must identify this purpose explicitly; legacy untagged
      // encrypted events fail closed.
    } else if (toDevicePurpose === "room-key" && roomSession &&
        /^[a-f0-9-]{36}$/i.test(roomSession.conversation_id || "") &&
        typeof roomSession.session_id === "string" &&
        /^[A-Za-z0-9+/_-]{8,128}$/.test(roomSession.session_id)) {
      roomSessionContext = await conversationContext(env, roomSession.conversation_id, session.id);
      if (!roomSessionContext) return json({ error: "CONVERSATION_NOT_FOUND" }, 404);
      const registered = await env.DB.prepare(
        "SELECT s.epoch, e.epoch AS current_epoch FROM crypto_megolm_sessions s JOIN crypto_conversation_epochs e ON e.conversation_id=s.conversation_id WHERE s.conversation_id=? AND s.sender_user_id=? AND s.sender_device_id=? AND s.session_id=? AND s.registered_at>?"
      ).bind(roomSession.conversation_id, session.id, senderDeviceId, roomSession.session_id, now - TO_DEVICE_TTL_MS).first();
      if (!registered || Number(registered.epoch) !== Number(registered.current_epoch)) {
        return json({ error: "CRYPTO_MEGOLM_SESSION_STALE" }, 409);
      }
    } else return json({ error: "CRYPTO_ROOM_KEY_SESSION_REQUIRED" }, 409);
  } else if (roomSession !== undefined || toDevicePurpose !== undefined) return json({ error: "CRYPTO_TO_DEVICE_INVALID" }, 400);
  let inserted = 0, total = 0;
  const statements = [];
  const queueTargets = new Map();
  const expiresAt = eventType === "m.room.encrypted" ? Number.MAX_SAFE_INTEGER : now + TO_DEVICE_TTL_MS;
  for (const [matrixId, deviceMap] of Object.entries(messages)) {
    const recipientName = parseMatrixUserId(matrixId);
    if (!recipientName || !deviceMap || typeof deviceMap !== "object" || Array.isArray(deviceMap)) {
      return json({ error: "CRYPTO_TO_DEVICE_INVALID" }, 400);
    }
    if (Object.keys(deviceMap).length > 50) return json({ error: "CRYPTO_TO_DEVICE_LIMIT" }, 413);
    const recipient = await authorizedContact(env, session.id, recipientName);
    if (!recipient) return json({ error: "CONTACT_PERMISSION_REQUIRED" }, 403);
    if (roomSessionContext && recipient.id !== session.id && recipient.id !== roomSessionContext.peerId) {
      return json({ error: "CRYPTO_ROOM_SESSION_RECIPIENT_INVALID" }, 403);
    }
    for (const [recipientDeviceId, content] of Object.entries(deviceMap)) {
      total++;
      queueTargets.set(recipient.id + ":" + recipientDeviceId, { userId: recipient.id, deviceId: recipientDeviceId, transactionId });
      if (total > MAX_TO_DEVICE_EVENTS || !validDeviceId(recipientDeviceId) || !validJsonObject(content, 32768)) {
        return json({ error: "CRYPTO_TO_DEVICE_LIMIT" }, 413);
      }
      const messageId = crypto.randomUUID();
      // Check revocation in the INSERT statement itself. A separate SELECT
      // followed by INSERT leaves a race in which a device can be revoked
      // after the check but before its room key reaches the inbox.
      if (roomSessionContext) {
        statements.push(env.DB.prepare(
          "INSERT OR IGNORE INTO crypto_to_device_inbox (id, recipient_user_id, recipient_device_id, sender_user_id, sender_device_id, event_type, content_json, transaction_id, created_at, expires_at) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM crypto_devices d WHERE d.user_id=? AND d.device_id=? AND d.revoked_at IS NULL AND d.approved_at IS NOT NULL AND d.device_auth_token_hash IS NOT NULL) AND EXISTS (SELECT 1 FROM crypto_devices r WHERE r.user_id=? AND r.device_id=? AND r.revoked_at IS NULL AND r.approved_at IS NOT NULL AND r.device_auth_token_hash IS NOT NULL) AND EXISTS (SELECT 1 FROM crypto_megolm_sessions s JOIN crypto_conversation_epochs e ON e.conversation_id=s.conversation_id WHERE s.conversation_id=? AND s.sender_user_id=? AND s.sender_device_id=? AND s.session_id=? AND s.epoch=e.epoch AND s.registered_at>?) AND (SELECT COUNT(*) FROM crypto_to_device_inbox q WHERE q.recipient_user_id=? AND q.recipient_device_id=? AND q.expires_at>?)<? AND (SELECT COUNT(*) FROM crypto_to_device_inbox q WHERE q.recipient_user_id=? AND q.expires_at>?)<?"
        ).bind(messageId, recipient.id, recipientDeviceId, session.id, senderDeviceId, eventType,
          JSON.stringify(content), transactionId, now, expiresAt,
          session.id, senderDeviceId, recipient.id, recipientDeviceId,
          roomSession.conversation_id, session.id, senderDeviceId, roomSession.session_id, now - TO_DEVICE_TTL_MS,
          recipient.id, recipientDeviceId, now, MAX_PENDING_TO_DEVICE_PER_DEVICE, recipient.id, now, MAX_PENDING_TO_DEVICE_PER_USER));
      } else {
        statements.push(env.DB.prepare(
          "INSERT OR IGNORE INTO crypto_to_device_inbox (id, recipient_user_id, recipient_device_id, sender_user_id, sender_device_id, event_type, content_json, transaction_id, created_at, expires_at) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM crypto_devices d WHERE d.user_id=? AND d.device_id=? AND d.revoked_at IS NULL AND d.approved_at IS NOT NULL AND d.device_auth_token_hash IS NOT NULL) AND EXISTS (SELECT 1 FROM crypto_devices r WHERE r.user_id=? AND r.device_id=? AND r.revoked_at IS NULL AND r.approved_at IS NOT NULL AND r.device_auth_token_hash IS NOT NULL) AND (SELECT COUNT(*) FROM crypto_to_device_inbox q WHERE q.recipient_user_id=? AND q.recipient_device_id=? AND q.expires_at>?)<? AND (SELECT COUNT(*) FROM crypto_to_device_inbox q WHERE q.recipient_user_id=? AND q.expires_at>?)<?"
        ).bind(messageId, recipient.id, recipientDeviceId, session.id, senderDeviceId, eventType,
          JSON.stringify(content), transactionId, now, expiresAt,
          session.id, senderDeviceId, recipient.id, recipientDeviceId,
          recipient.id, recipientDeviceId, now, MAX_PENDING_TO_DEVICE_PER_DEVICE, recipient.id, now, MAX_PENDING_TO_DEVICE_PER_USER));
      }
    }
  }
  if (statements.length) {
    const result = await env.DB.batch(statements);
    inserted = result.reduce((sum, item) => sum + Number(item.meta?.changes || 0), 0);
  }
  if (eventType === "m.room.encrypted") {
    for (const target of queueTargets.values()) {
      const [pendingDevice, pendingUser, duplicate] = await Promise.all([
        env.DB.prepare("SELECT COUNT(*) AS count FROM crypto_to_device_inbox WHERE recipient_user_id=? AND recipient_device_id=? AND expires_at>?")
          .bind(target.userId, target.deviceId, now).first(),
        env.DB.prepare("SELECT COUNT(*) AS count FROM crypto_to_device_inbox WHERE recipient_user_id=? AND expires_at>?")
          .bind(target.userId, now).first(),
        env.DB.prepare("SELECT 1 AS present FROM crypto_to_device_inbox WHERE recipient_user_id=? AND recipient_device_id=? AND transaction_id=? LIMIT 1")
          .bind(target.userId, target.deviceId, target.transactionId).first()
      ]);
      if (!duplicate && (Number(pendingDevice?.count || 0) >= MAX_PENDING_TO_DEVICE_PER_DEVICE ||
          Number(pendingUser?.count || 0) >= MAX_PENDING_TO_DEVICE_PER_USER)) {
        return json({ error: "CRYPTO_TO_DEVICE_QUEUE_FULL", message: "受信端末の未確認鍵配送が上限に達しています。受信端末を同期するか、失効してください。" }, 429);
      }
    }
  }
  return json({ event_id: transactionId, queued: inserted });
}

async function syncInbox(request, env, session, now) {
  const deviceId = requestDeviceId(request);
  if (!await requireDevice(env, session.id, deviceId, now, request)) return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);
  await env.DB.prepare(
    "INSERT OR IGNORE INTO crypto_conversation_epochs (conversation_id, epoch, updated_at) SELECT conversation_id, 1, ? FROM conversation_members WHERE user_id=?"
  ).bind(now, session.id).run();
  await env.DB.prepare("DELETE FROM crypto_to_device_inbox WHERE expires_at<=?").bind(now).run();
  await env.DB.prepare("DELETE FROM crypto_megolm_sessions WHERE registered_at<=?").bind(now - TO_DEVICE_TTL_MS).run();
  const [result, epochRows] = await Promise.all([
    env.DB.prepare(
      "SELECT id, sender_user_id, sender_device_id, event_type, content_json, created_at FROM crypto_to_device_inbox WHERE recipient_user_id=? AND recipient_device_id=? AND expires_at>? ORDER BY created_at, id LIMIT 100"
    ).bind(session.id, deviceId, now).all(),
    env.DB.prepare(
      "SELECT cm.conversation_id, ce.epoch FROM conversation_members cm JOIN crypto_conversation_epochs ce ON ce.conversation_id=cm.conversation_id WHERE cm.user_id=? ORDER BY cm.conversation_id"
    ).bind(session.id).all()
  ]);
  const events = [];
  for (const row of result.results || []) {
    let content;
    try { content = JSON.parse(row.content_json); } catch { continue; }
    const sender = await env.DB.prepare("SELECT user_id FROM users WHERE id=?").bind(row.sender_user_id).first();
    if (!sender) continue;
    events.push({
      id: row.id,
      event: {
        event_id: "$" + row.id.replace(/-/g, ""),
        type: row.event_type,
        sender: matrixUserId(sender.user_id),
        origin_server_ts: Number(row.created_at),
        content
      }
    });
  }
  const [count, fallback] = await Promise.all([
    env.DB.prepare(
      "SELECT COUNT(*) AS count FROM crypto_one_time_keys WHERE user_id=? AND device_id=? AND algorithm='signed_curve25519' AND is_fallback=0 AND claimed_at IS NULL"
    ).bind(session.id, deviceId).first(),
    env.DB.prepare(
      "SELECT COUNT(*) AS count FROM crypto_one_time_keys WHERE user_id=? AND device_id=? AND algorithm='signed_curve25519' AND is_fallback=1 AND claimed_at IS NULL"
    ).bind(session.id, deviceId).first()
  ]);
  return json({
    events,
    revocation_epochs: (epochRows.results || []).map(row => ({ conversation_id: row.conversation_id, epoch: Number(row.epoch) })),
    one_time_key_counts: { signed_curve25519: Number(count?.count || 0) },
    unused_fallback_key_types: Number(fallback?.count || 0) ? ["signed_curve25519"] : []
  });
}

async function acknowledgeInbox(request, env, session) {
  const deviceId = requestDeviceId(request);
  if (!await requireDevice(env, session.id, deviceId, Date.now(), request)) return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);
  let body;
  try { body = await readBody(request); } catch (error) { return json({ error: error.message }, 400); }
  if (!Array.isArray(body.event_ids) || body.event_ids.length > 100 ||
      body.event_ids.some(id => typeof id !== "string" || !(/^[a-f0-9]{32}$/i.test(id) || /^[a-f0-9-]{36}$/i.test(id)))) {
    return json({ error: "CRYPTO_INBOX_ACK_INVALID" }, 400);
  }
  if (!body.event_ids.length) return json({ acknowledged: 0 });
  const placeholders = body.event_ids.map(() => "?").join(",");
  const result = await env.DB.prepare(
    "DELETE FROM crypto_to_device_inbox WHERE recipient_user_id=? AND recipient_device_id=? AND id IN (" + placeholders + ")"
  ).bind(session.id, deviceId, ...body.event_ids).run();
  return json({ acknowledged: Number(result.meta?.changes || 0) });
}

async function conversationContext(env, conversationId, userId) {
  if (!/^[a-f0-9-]{36}$/i.test(conversationId)) return null;
  const rows = await env.DB.prepare(
    "SELECT MIN(peer.user_id) AS peer_id FROM conversation_members mine JOIN conversation_members peer ON peer.conversation_id=mine.conversation_id AND peer.user_id<>mine.user_id WHERE mine.conversation_id=? AND mine.user_id=? GROUP BY mine.conversation_id HAVING COUNT(DISTINCT peer.user_id)=1 LIMIT 1"
  ).bind(conversationId, userId).all();
  const peerId = rows.results?.[0]?.peer_id;
  if (!peerId) return null;
  const [a, b] = orderedPair(userId, peerId);
  const contact = await env.DB.prepare(
    "SELECT 1 AS ok FROM verified_contact_pairs WHERE user_a_id=? AND user_b_id=?"
  ).bind(a, b).first();
  return contact ? { peerId } : null;
}

async function conversationCryptoMode(env, session, conversationId) {
  const context = await conversationContext(env, conversationId, session.id);
  if (!context) return null;
  const [mode, mine, peer] = await Promise.all([
    env.DB.prepare(
      "SELECT protocol_version, enabled_at FROM conversation_crypto_modes WHERE conversation_id=?"
    ).bind(conversationId).first(),
    env.DB.prepare(
      "SELECT 1 AS approved FROM conversation_crypto_approvals WHERE conversation_id=? AND user_id=?"
    ).bind(conversationId, session.id).first(),
    env.DB.prepare(
      "SELECT 1 AS approved FROM conversation_crypto_approvals WHERE conversation_id=? AND user_id=?"
    ).bind(conversationId, context.peerId).first()
  ]);
  return {
    protocolVersion: Number(mode?.protocol_version || 1),
    enabledAt: Number(mode?.enabled_at || 0),
    approvedByMe: !!mine,
    approvedByPeer: !!peer,
    pendingApproval: !mode && !!mine
  };
}

async function enableConversationV2(request, env, session, conversationId, now) {
  const requesterDeviceId = requestDeviceId(request);
  if (!await requireDevice(env, session.id, requesterDeviceId, now, request)) return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);
  const context = await conversationContext(env, conversationId, session.id);
  if (!context) return json({ error: "CONVERSATION_NOT_FOUND" }, 404);
  const [self, peer, selfPending, peerPending] = await Promise.all([
    env.DB.prepare("SELECT COUNT(*) AS count FROM crypto_devices WHERE user_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL AND device_auth_token_hash IS NOT NULL").bind(session.id).first(),
    env.DB.prepare("SELECT COUNT(*) AS count FROM crypto_devices WHERE user_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL AND device_auth_token_hash IS NOT NULL").bind(context.peerId).first(),
    env.DB.prepare("SELECT COUNT(*) AS count FROM crypto_devices WHERE user_id=? AND revoked_at IS NULL AND (approved_at IS NULL OR device_auth_token_hash IS NULL)").bind(session.id).first(),
    env.DB.prepare("SELECT COUNT(*) AS count FROM crypto_devices WHERE user_id=? AND revoked_at IS NULL AND (approved_at IS NULL OR device_auth_token_hash IS NULL)").bind(context.peerId).first()
  ]);
  if (Number(selfPending?.count || 0) || Number(peerPending?.count || 0)) {
    return json({ error: "CRYPTO_DEVICE_APPROVAL_REQUIRED", message: "未承認の端末があります。双方の端末一覧から承認または失効を完了してください。" }, 409);
  }
  if (Number(self?.count || 0) < 1 || Number(peer?.count || 0) < 1) {
    return json({ error: "CRYPTO_V2_DEVICES_REQUIRED", message: "双方の端末で新しい暗号化デバイスを登録する必要があります。" }, 409);
  }
  await env.DB.prepare(
    "INSERT OR IGNORE INTO conversation_crypto_approvals (conversation_id, user_id, approved_at) VALUES (?, ?, ?)"
  ).bind(conversationId, session.id, now).run();
  const approvals = await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM conversation_crypto_approvals WHERE conversation_id=? AND user_id IN (?, ?)"
  ).bind(conversationId, session.id, context.peerId).first();
  if (Number(approvals?.count || 0) === 2) {
    await env.DB.prepare(
      "INSERT OR IGNORE INTO conversation_crypto_modes (conversation_id, protocol_version, enabled_by_user_id, enabled_at) VALUES (?, 2, ?, ?)"
    ).bind(conversationId, session.id, now).run();
  }
  const result = await conversationCryptoMode(env, session, conversationId);
  return json(result || { protocolVersion: 1 });
}

async function registerMegolmSession(request, env, session, conversationId, now) {
  const deviceId = requestDeviceId(request);
  if (!await requireDevice(env, session.id, deviceId, now, request)) return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);
  if (!await conversationContext(env, conversationId, session.id)) return json({ error: "CONVERSATION_NOT_FOUND" }, 404);
  const mode = await env.DB.prepare("SELECT protocol_version FROM conversation_crypto_modes WHERE conversation_id=?").bind(conversationId).first();
  if (Number(mode?.protocol_version || 1) !== 2) return json({ error: "CRYPTO_PROTOCOL_NOT_ENABLED" }, 409);
  let body;
  try { body = await readBody(request); } catch (error) { return json({ error: error.message }, 400); }
  if (typeof body.session_id !== "string" || !/^[A-Za-z0-9+/_-]{8,128}$/.test(body.session_id)) {
    return json({ error: "CRYPTO_MEGOLM_SESSION_INVALID" }, 400);
  }
  if (!Number.isSafeInteger(body.expected_epoch) || body.expected_epoch < 1) {
    return json({ error: "CRYPTO_REVOCATION_EPOCH_REQUIRED" }, 400);
  }
  await env.DB.prepare(
    "DELETE FROM crypto_megolm_sessions WHERE registered_at<=?"
  ).bind(now - TO_DEVICE_TTL_MS).run();
  await env.DB.prepare(
    "INSERT OR IGNORE INTO crypto_conversation_epochs (conversation_id, epoch, updated_at) VALUES (?, 1, ?)"
  ).bind(conversationId, now).run();
  // The epoch is captured by the preceding sync. If another device revokes
  // anything after that sync but before registration, this conditional INSERT
  // must fail rather than blessing a stale local Megolm session with the new epoch.
  // Expired registrations are collected on write, and each device has a hard
  // cap so abandoned session creation cannot grow this ledger without bound.
  // Permanently claim the sender-device/session ID before creating its
  // expiring active registration. The claim survives revoke, send, and TTL
  // cleanup, so a key that was ever distributed can never be blessed again.
  // Both statements run in one D1 transaction. A per-request token proves that
  // this request created the claim; an old claim cannot recreate a deleted row.
  const registrationToken = crypto.randomUUID();
  await env.DB.batch([
    env.DB.prepare(
      "INSERT OR IGNORE INTO crypto_megolm_session_ids (sender_user_id, sender_device_id, session_id, conversation_id, first_registered_at, registration_token) SELECT ?, ?, ?, ?, ?, ? FROM crypto_conversation_epochs WHERE conversation_id=? AND epoch=? AND EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL AND device_auth_token_hash IS NOT NULL) AND NOT EXISTS (SELECT 1 FROM crypto_megolm_session_ids WHERE sender_user_id=? AND sender_device_id=? AND session_id=?) AND NOT EXISTS (SELECT 1 FROM crypto_used_megolm_sessions WHERE sender_user_id=? AND sender_device_id=? AND session_id=?) AND (SELECT COUNT(*) FROM crypto_megolm_sessions WHERE sender_user_id=? AND sender_device_id=? AND registered_at>?)<?"
    ).bind(session.id, deviceId, body.session_id, conversationId, now, registrationToken,
      conversationId, body.expected_epoch, session.id, deviceId,
      session.id, deviceId, body.session_id,
      session.id, deviceId, body.session_id,
      session.id, deviceId, now - TO_DEVICE_TTL_MS, MAX_PENDING_MEGOLM_REGISTRATIONS_PER_DEVICE),
    env.DB.prepare(
      "INSERT OR IGNORE INTO crypto_megolm_sessions (conversation_id, sender_user_id, sender_device_id, session_id, epoch, registered_at) SELECT ?, ?, ?, ?, epoch, ? FROM crypto_conversation_epochs WHERE conversation_id=? AND epoch=? AND EXISTS (SELECT 1 FROM crypto_megolm_session_ids WHERE sender_user_id=? AND sender_device_id=? AND session_id=? AND conversation_id=? AND registration_token=?) AND EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL AND device_auth_token_hash IS NOT NULL)"
    ).bind(conversationId, session.id, deviceId, body.session_id, now, conversationId, body.expected_epoch,
      session.id, deviceId, body.session_id, conversationId, registrationToken, session.id, deviceId)
  ]);
  const row = await env.DB.prepare(
    "SELECT s.epoch, e.epoch AS current_epoch FROM crypto_megolm_sessions s JOIN crypto_conversation_epochs e ON e.conversation_id=s.conversation_id WHERE s.conversation_id=? AND s.sender_user_id=? AND s.sender_device_id=? AND s.session_id=? AND s.registered_at>?"
  ).bind(conversationId, session.id, deviceId, body.session_id, now - TO_DEVICE_TTL_MS).first();
  if (!row || Number(row.epoch) !== Number(row.current_epoch) || Number(row.epoch) !== Number(body.expected_epoch)) {
    // Distinguish a genuine stale-epoch race from a full pending-session
    // queue. The client must invalidate stale sessions immediately, not treat
    // a revocation race as temporary backpressure.
    const currentEpoch = await env.DB.prepare(
      "SELECT epoch FROM crypto_conversation_epochs WHERE conversation_id=?"
    ).bind(conversationId).first();
    if (!currentEpoch || Number(currentEpoch.epoch) !== Number(body.expected_epoch)) {
      return json({ error: "CRYPTO_MEGOLM_SESSION_STALE" }, 409);
    }
    const pending = await env.DB.prepare(
      "SELECT COUNT(*) AS count FROM crypto_megolm_sessions WHERE sender_user_id=? AND sender_device_id=? AND registered_at>?"
    ).bind(session.id, deviceId, now - TO_DEVICE_TTL_MS).first();
    if (Number(pending?.count || 0) >= MAX_PENDING_MEGOLM_REGISTRATIONS_PER_DEVICE) {
      return json({ error: "CRYPTO_MEGOLM_SESSION_QUEUE_FULL", message: "未完了の暗号セッションが多すぎます。端末を同期してから再試行してください。" }, 429);
    }
    return json({ error: "CRYPTO_MEGOLM_SESSION_STALE" }, 409);
  }
  return json({ registered: true, epoch: Number(row.epoch) });
}

async function sendRoomMessage(request, env, session, conversationId, now, ctx) {
  const deviceId = requestDeviceId(request);
  const senderDevice = await requireDevice(env, session.id, deviceId, now, request);
  if (!senderDevice) return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);
  const context = await conversationContext(env, conversationId, session.id);
  if (!context) return json({ error: "CONVERSATION_NOT_FOUND" }, 404);
  const mode = await env.DB.prepare(
    "SELECT protocol_version FROM conversation_crypto_modes WHERE conversation_id=?"
  ).bind(conversationId).first();
  if (Number(mode?.protocol_version || 1) !== 2) return json({ error: "CRYPTO_PROTOCOL_NOT_ENABLED" }, 409);
  let body;
  try { body = await readBody(request); } catch (error) { return json({ error: error.message }, 400); }
  if (!validJsonObject(body.encrypted_event, 12000) ||
      body.encrypted_event.algorithm !== "m.megolm.v1.aes-sha2" ||
      typeof body.encrypted_event.ciphertext !== "string" ||
      typeof body.encrypted_event.session_id !== "string" ||
      !/^[A-Za-z0-9+/_-]{8,128}$/.test(body.encrypted_event.session_id) ||
      typeof body.encrypted_event.sender_key !== "string" ||
      !/^[A-Za-z0-9+/_-]{43}=?$/.test(body.encrypted_event.sender_key) ||
      typeof body.encrypted_event.device_id !== "string" ||
      body.encrypted_event.device_id !== requestDeviceId(request) ||
      !validDeviceId(body.encrypted_event.device_id)) {
    return json({ error: "CRYPTO_ENVELOPE_INVALID" }, 400);
  }
  let registeredDeviceKeys;
  try { registeredDeviceKeys = JSON.parse(senderDevice.device_keys_json); } catch {
    return json({ error: "CRYPTO_DEVICE_CORRUPT" }, 503);
  }
  const registeredSenderKey = registeredDeviceKeys?.keys?.["curve25519:" + deviceId];
  if (registeredSenderKey !== body.encrypted_event.sender_key) {
    return json({ error: "CRYPTO_SENDER_KEY_MISMATCH", message: "暗号化イベントの送信鍵が登録済み端末の公開鍵と一致しません。" }, 400);
  }
  const encoded = JSON.stringify(body.encrypted_event);
  if (encoded.length < 80 || encoded.length > 12000) return json({ error: "CRYPTO_ENVELOPE_SIZE_INVALID" }, 400);
  const id = crypto.randomUUID(), expiresAt = now + 60 * 60 * 1000;
  // Enforce one-time use of each Megolm session ID server-side. This prevents
  // stale clients from silently continuing to send multiple messages under a
  // 100-message session even if their local SDK settings are outdated.
  const results = await env.DB.batch([
    env.DB.prepare(
      "INSERT OR IGNORE INTO crypto_used_megolm_sessions (conversation_id, sender_user_id, sender_device_id, session_id, message_id, created_at) SELECT ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM crypto_megolm_sessions s JOIN crypto_conversation_epochs e ON e.conversation_id=s.conversation_id WHERE s.conversation_id=? AND s.sender_user_id=? AND s.sender_device_id=? AND s.session_id=? AND s.epoch=e.epoch AND s.registered_at>?) AND EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL AND device_auth_token_hash IS NOT NULL)"
    ).bind(conversationId, session.id, deviceId, body.encrypted_event.session_id, id, now,
      conversationId, session.id, deviceId, body.encrypted_event.session_id, now - TO_DEVICE_TTL_MS, session.id, deviceId),
    env.DB.prepare(
      "INSERT INTO encrypted_messages (id, conversation_id, sender_user_id, ciphertext, nonce, algorithm, created_at, expires_at, protocol_version, sender_device_id) SELECT ?, ?, ?, ?, '', 'MATRIX-MEGOLM-V1', ?, ?, 2, ? WHERE EXISTS (SELECT 1 FROM crypto_used_megolm_sessions u JOIN crypto_megolm_sessions s ON s.conversation_id=u.conversation_id AND s.sender_user_id=u.sender_user_id AND s.sender_device_id=u.sender_device_id AND s.session_id=u.session_id JOIN crypto_conversation_epochs e ON e.conversation_id=s.conversation_id WHERE u.conversation_id=? AND u.sender_user_id=? AND u.sender_device_id=? AND u.session_id=? AND u.message_id=? AND s.epoch=e.epoch AND s.registered_at>?) AND EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL AND device_auth_token_hash IS NOT NULL)"
    ).bind(id, conversationId, session.id, encoded, now, expiresAt, deviceId,
      conversationId, session.id, deviceId, body.encrypted_event.session_id, id, now - TO_DEVICE_TTL_MS, session.id, deviceId),
    env.DB.prepare(
      "DELETE FROM crypto_megolm_sessions WHERE conversation_id=? AND sender_user_id=? AND sender_device_id=? AND session_id=? AND EXISTS (SELECT 1 FROM encrypted_messages WHERE id=?)"
    ).bind(conversationId, session.id, deviceId, body.encrypted_event.session_id, id)
  ]);
  if (Number(results?.[0]?.meta?.changes || 0) !== 1 || Number(results?.[1]?.meta?.changes || 0) !== 1 || Number(results?.[2]?.meta?.changes || 0) !== 1) {
    return json({
      error: "CRYPTO_MEGOLM_SESSION_STALE_OR_REUSED",
      message: "暗号セッションが失効世代と一致しないか、すでに使用されています。同期して新しい暗号セッションを作成してください。"
    }, 409);
  }
  const pushTask = sendPushToUser(env, context.peerId, conversationId).catch(() => {});
  if (ctx?.waitUntil) ctx.waitUntil(pushTask);
  else void pushTask;
  return json({ id, createdAt: now, expiresAt, protocolVersion: 2 }, 201);
}

export async function handleCryptoApi(request, env, session, { url, now = Date.now(), ctx }) {
  const path = url.pathname;
  const method = request.method;
  if (!path.startsWith("/api/crypto/")) return null;
  if (env.SECURECHAT_CRYPTO_V2_ENABLED !== "true") {
    return json({ error: "CRYPTO_V2_DISABLED", enabled: false }, 503);
  }
  try {
    const schema = await env.DB.prepare(
      "SELECT version FROM crypto_schema_versions WHERE id=1"
    ).first();
    if (!schema || Number(schema.version) < 27) {
      return json({
        error: "CRYPTO_V2_SCHEMA_NOT_READY",
        message: "前方秘匿性に必要なD1マイグレーションがすべて適用されていません。"
      }, 503);
    }
  } catch {
    return json({
      error: "CRYPTO_V2_SCHEMA_NOT_READY",
      message: "前方秘匿性に必要なD1マイグレーションがすべて適用されていません。"
    }, 503);
  }

  if (path === "/api/crypto/status" && method === "GET") {
    // Do not advertise forward secrecy as ready unless all epoch, device-auth,
    // revocation, and single-use Megolm storage components exist in active D1.
    try {
      await Promise.all([
        env.DB.prepare("SELECT COUNT(*) AS count FROM crypto_used_megolm_sessions").first(),
        env.DB.prepare("SELECT COUNT(*) AS count FROM crypto_conversation_epochs").first(),
        env.DB.prepare("SELECT COUNT(*) AS count FROM crypto_megolm_sessions").first(),
        env.DB.prepare("SELECT COUNT(*) AS count FROM crypto_megolm_session_ids").first(),
        env.DB.prepare("SELECT COUNT(*) AS count FROM crypto_devices WHERE device_auth_token_hash IS NOT NULL").first(),
        env.DB.prepare("SELECT revocation_token FROM crypto_devices LIMIT 1").first()
      ]);
    } catch {
      return json({
        enabled: true,
        protocolVersion: 2,
        forwardSecrecyRequired: true,
        forwardSecrecyReady: false,
        error: "CRYPTO_FORWARD_SECRECY_STORAGE_UNAVAILABLE",
        message: "前方秘匿性に必要なD1マイグレーションが適用されていません。"
      }, 503);
    }
    const currentDeviceId = requestDeviceId(request);
    const [devices, currentDevice] = await Promise.all([
      env.DB.prepare(
        "SELECT COUNT(*) AS count FROM crypto_devices WHERE user_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL AND device_auth_token_hash IS NOT NULL"
      ).bind(session.id).first(),
      validDeviceId(currentDeviceId)
        ? env.DB.prepare("SELECT revoked_at, approved_at, device_auth_token_hash FROM crypto_devices WHERE user_id=? AND device_id=?")
            .bind(session.id, currentDeviceId).first()
        : Promise.resolve(null)
    ]);
    const deviceAuthRegistered = !!currentDevice?.device_auth_token_hash;
    const deviceApprovalRequired = !!currentDevice && !currentDevice.revoked_at &&
      (currentDevice.approved_at === null || currentDevice.approved_at === undefined);
    return json({
      enabled: true,
      protocolVersion: 2,
      forwardSecrecyRequired: true,
      forwardSecrecyReady: true,
      forwardSecrecyPolicy: "one-megolm-message-session-over-olm-double-ratchet-with-revocation-epochs",
      sessionRotationMessages: 1,
      deviceCount: Number(devices?.count || 0),
      deviceRegistered: !!currentDevice && !currentDevice.revoked_at && deviceAuthRegistered,
      deviceAuthRegistered,
      deviceApproved: !!currentDevice && !currentDevice.revoked_at && deviceAuthRegistered && !deviceApprovalRequired,
      deviceApprovalRequired
    });
  }
  if (path === "/api/crypto/devices" && method === "GET") {
    const rows = await env.DB.prepare(
      "SELECT device_id, device_keys_json, created_at, updated_at, last_seen_at, revoked_at, approved_at, approved_by_device_id, device_auth_token_hash FROM crypto_devices WHERE user_id=? ORDER BY created_at"
    ).bind(session.id).all();
    return json({
      devices: (rows.results || []).map(row => {
        let keys = {};
        try { keys = JSON.parse(row.device_keys_json); } catch {}
        return {
          deviceId: row.device_id,
          displayName: typeof keys.display_name === "string" ? keys.display_name.slice(0, 80) : "",
          createdAt: Number(row.created_at),
          lastSeenAt: Number(row.last_seen_at),
          revokedAt: row.revoked_at === null ? null : Number(row.revoked_at),
          approvedAt: row.approved_at === null ? null : Number(row.approved_at),
          approvedByDeviceId: row.approved_by_device_id || null,
          deviceAuthRegistered: !!row.device_auth_token_hash,
          approvalRequired: row.revoked_at === null && row.approved_at === null
        };
      })
    });
  }
  if (path === "/api/crypto/devices/auth-token" && method === "POST") {
    const deviceId = requestDeviceId(request);
    if (!validDeviceId(deviceId)) return json({ error: "CRYPTO_DEVICE_REQUIRED" }, 400);
    let body;
    try { body = await readBody(request); } catch (error) { return json({ error: error.message }, 400); }
    const token = requestDeviceAuthToken(request);
    const signature = body.device_auth_signature;
    const row = await env.DB.prepare(
      "SELECT device_keys_json, device_auth_token_hash, revoked_at FROM crypto_devices WHERE user_id=? AND device_id=?"
    ).bind(session.id, deviceId).first();
    if (!row) return json({ error: "CRYPTO_DEVICE_NOT_FOUND" }, 404);
    if (row.revoked_at !== null && row.revoked_at !== undefined) return json({ error: "CRYPTO_DEVICE_REVOKED" }, 409);
    if (typeof token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(token) ||
        requestDeviceAuthToken(request) !== token) {
      return json({ error: "CRYPTO_DEVICE_AUTH_TOKEN_INVALID" }, 401);
    }
    const tokenHash = await hashDeviceAuthToken(token);
    if (row.device_auth_token_hash) {
      if (!constantTimeStringEqual(row.device_auth_token_hash, tokenHash)) {
        return json({ error: "CRYPTO_DEVICE_AUTH_TOKEN_MISMATCH" }, 401);
      }
      return json({ registered: true, alreadyRegistered: true });
    }
    let deviceKeys;
    try { deviceKeys = JSON.parse(row.device_keys_json); } catch { return json({ error: "CRYPTO_DEVICE_CORRUPT" }, 503); }
    if (!await verifyDeviceAuthTokenSignature(session.user_id, deviceId, deviceKeys, token, signature)) {
      return json({ error: "CRYPTO_DEVICE_AUTH_TOKEN_SIGNATURE_REQUIRED" }, 401);
    }
    const result = await env.DB.prepare(
      "UPDATE crypto_devices SET device_auth_token_hash=? WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND device_auth_token_hash IS NULL"
    ).bind(tokenHash, session.id, deviceId).run();
    if (Number(result.meta?.changes || 0) !== 1) {
      const current = await env.DB.prepare(
        "SELECT device_auth_token_hash FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL"
      ).bind(session.id, deviceId).first();
      if (!constantTimeStringEqual(current?.device_auth_token_hash, tokenHash)) {
        return json({ error: "CRYPTO_DEVICE_AUTH_TOKEN_CONFLICT" }, 409);
      }
    }
    return json({ registered: true, alreadyRegistered: false });
  }
  const approveDeviceMatch = path.match(/^\/api\/crypto\/devices\/([A-Za-z0-9._=-]{8,64})\/approve$/);
  if (approveDeviceMatch && method === "POST") {
    const approverDeviceId = requestDeviceId(request);
    if (!await requireDevice(env, session.id, approverDeviceId, now, request)) {
      return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);
    }
    const targetDeviceId = approveDeviceMatch[1];
    if (targetDeviceId === approverDeviceId) return json({ error: "CRYPTO_CANNOT_APPROVE_CURRENT_DEVICE" }, 409);
    const target = await env.DB.prepare(
      "SELECT revoked_at, approved_at FROM crypto_devices WHERE user_id=? AND device_id=?"
    ).bind(session.id, targetDeviceId).first();
    if (!target) return json({ error: "CRYPTO_DEVICE_NOT_FOUND" }, 404);
    if (target.revoked_at !== null && target.revoked_at !== undefined) return json({ error: "CRYPTO_DEVICE_REVOKED" }, 409);
    if (target.approved_at !== null && target.approved_at !== undefined) return json({ approved: true, alreadyApproved: true });
    const result = await env.DB.prepare(
      "UPDATE crypto_devices SET approved_at=?, approved_by_device_id=?, updated_at=? WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND approved_at IS NULL AND EXISTS (SELECT 1 FROM crypto_devices approver WHERE approver.user_id=? AND approver.device_id=? AND approver.revoked_at IS NULL AND approver.approved_at IS NOT NULL AND approver.device_auth_token_hash IS NOT NULL)"
    ).bind(now, approverDeviceId, now, session.id, targetDeviceId, session.id, approverDeviceId).run();
    if (Number(result.meta?.changes || 0) !== 1) return json({ error: "CRYPTO_DEVICE_APPROVAL_CONFLICT" }, 409);
    return json({ approved: true, deviceId: targetDeviceId, approvedAt: now });
  }
  const revokeDeviceMatch = path.match(/^\/api\/crypto\/devices\/([A-Za-z0-9._=-]{8,64})\/revoke$/);
  if (revokeDeviceMatch && method === "POST") {
    const senderDeviceId = requestDeviceId(request);
    if (!await requireDevice(env, session.id, senderDeviceId, now, request)) {
      return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);
    }
    const targetDeviceId = revokeDeviceMatch[1];
    if (targetDeviceId === senderDeviceId) {
      return json({ error: "CRYPTO_CANNOT_REVOKE_CURRENT_DEVICE", message: "現在使用中の端末は、別の端末またはアカウント回復手順から失効してください。" }, 409);
    }
    const target = await env.DB.prepare(
      "SELECT revoked_at FROM crypto_devices WHERE user_id=? AND device_id=?"
    ).bind(session.id, targetDeviceId).first();
    if (!target) return json({ error: "CRYPTO_DEVICE_NOT_FOUND" }, 404);
    if (target.revoked_at !== null && target.revoked_at !== undefined) {
      return json({ revoked: true, deviceId: targetDeviceId, alreadyRevoked: true });
    }
    // Revocation, key cleanup, and epoch advancement are one D1 transaction.
    // A unique operation token prevents two requests in the same millisecond
    // from both treating the first request's revoked_at timestamp as their own.
    const revocationToken = crypto.randomUUID();
    const revoked = await env.DB.batch([
      env.DB.prepare("UPDATE crypto_devices SET revoked_at=?, revocation_token=?, updated_at=? WHERE user_id=? AND device_id=? AND revoked_at IS NULL")
        .bind(now, revocationToken, now, session.id, targetDeviceId),
      env.DB.prepare("DELETE FROM crypto_one_time_keys WHERE user_id=? AND device_id=? AND EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at=? AND revocation_token=?)")
        .bind(session.id, targetDeviceId, session.id, targetDeviceId, now, revocationToken),
      env.DB.prepare("DELETE FROM crypto_to_device_inbox WHERE recipient_user_id=? AND recipient_device_id=? AND EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at=? AND revocation_token=?)")
        .bind(session.id, targetDeviceId, session.id, targetDeviceId, now, revocationToken),
      env.DB.prepare("UPDATE crypto_conversation_epochs SET epoch=epoch+1, updated_at=? WHERE conversation_id IN (SELECT conversation_id FROM conversation_members WHERE user_id=?) AND EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at=? AND revocation_token=?)")
        .bind(now, session.id, session.id, targetDeviceId, now, revocationToken),
      env.DB.prepare("INSERT OR IGNORE INTO crypto_conversation_epochs (conversation_id, epoch, updated_at) SELECT conversation_id, 1, ? FROM conversation_members WHERE user_id=? AND EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at=? AND revocation_token=?)")
        .bind(now, session.id, session.id, targetDeviceId, now, revocationToken),
      env.DB.prepare("DELETE FROM crypto_megolm_sessions WHERE conversation_id IN (SELECT conversation_id FROM conversation_members WHERE user_id=?) AND EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND device_id=? AND revoked_at=? AND revocation_token=?)")
        .bind(session.id, session.id, targetDeviceId, now, revocationToken)
    ]);
    if (Number(revoked?.[0]?.meta?.changes || 0) !== 1) return json({ error: "CRYPTO_DEVICE_REVOCATION_CONFLICT" }, 409);
    return json({
      revoked: true,
      deviceId: targetDeviceId,
      epochsAdvanced: Number(revoked?.[3]?.meta?.changes || 0) + Number(revoked?.[4]?.meta?.changes || 0)
    });
  }
  if (path === "/api/crypto/devices/recovery-approve" && method === "POST") {
    const deviceId = requestDeviceId(request);
    if (!validDeviceId(deviceId)) return json({ error: "CRYPTO_DEVICE_REQUIRED" }, 400);
    const token = requestDeviceAuthToken(request);
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return json({ error: "CRYPTO_DEVICE_AUTH_TOKEN_INVALID" }, 401);
    const tokenHash = await hashDeviceAuthToken(token);
    const device = await env.DB.prepare(
      "SELECT revoked_at, approved_at, device_auth_token_hash FROM crypto_devices WHERE user_id=? AND device_id=?"
    ).bind(session.id, deviceId).first();
    if (!device) return json({ error: "CRYPTO_DEVICE_NOT_FOUND" }, 404);
    if (device.revoked_at !== null && device.revoked_at !== undefined) return json({ error: "CRYPTO_DEVICE_REVOKED" }, 409);
    if (!constantTimeStringEqual(device.device_auth_token_hash, tokenHash)) {
      return json({ error: "CRYPTO_DEVICE_AUTH_TOKEN_INVALID" }, 401);
    }
    if (device.approved_at !== null && device.approved_at !== undefined) {
      return json({ approved: true, alreadyApproved: true });
    }
    const approvedDevice = await env.DB.prepare(
      "SELECT 1 AS ok FROM crypto_devices WHERE user_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL LIMIT 1"
    ).bind(session.id).first();
    if (approvedDevice) return json({ approved: false, approval_required: true });
    const sessionCreatedAt = Number(session.created_at);
    const recentLogin = Number.isSafeInteger(sessionCreatedAt) &&
      sessionCreatedAt <= now && now - sessionCreatedAt <= DEVICE_RECOVERY_REAUTH_MS;
    if (!recentLogin) {
      return json({
        error: "CRYPTO_DEVICE_RECOVERY_REAUTH_REQUIRED",
        message: "信頼済み端末が残っていません。アカウントのパスワードで再ログインしてから、端末の回復を完了してください。"
      }, 428);
    }
    const promoted = await env.DB.prepare(
      "UPDATE crypto_devices SET approved_at=?, approved_by_device_id=NULL, updated_at=? WHERE user_id=? AND device_id=? AND revoked_at IS NULL AND approved_at IS NULL AND device_auth_token_hash=? AND NOT EXISTS (SELECT 1 FROM crypto_devices WHERE user_id=? AND revoked_at IS NULL AND approved_at IS NOT NULL)"
    ).bind(now, now, session.id, deviceId, tokenHash, session.id).run();
    if (Number(promoted.meta?.changes || 0) === 1) return json({ approved: true, recovered: true });
    const current = await env.DB.prepare(
      "SELECT revoked_at, approved_at FROM crypto_devices WHERE user_id=? AND device_id=?"
    ).bind(session.id, deviceId).first();
    if (current?.revoked_at !== null && current?.revoked_at !== undefined) return json({ error: "CRYPTO_DEVICE_REVOKED" }, 409);
    if (current?.approved_at !== null && current?.approved_at !== undefined) return json({ approved: true, alreadyApproved: true });
    return json({ approved: false, approval_required: true });
  }
  if (path === "/api/crypto/keys/upload" && method === "POST") return uploadKeys(request, env, session, now);
  if (path === "/api/crypto/keys/query" && method === "POST") return queryKeys(request, env, session, now);
  if (path === "/api/crypto/keys/claim" && method === "POST") return claimKeys(request, env, session, now);
  if (path === "/api/crypto/to-device" && method === "POST") return sendToDevice(request, env, session, now);
  if (path === "/api/crypto/sync" && method === "GET") return syncInbox(request, env, session, now);
  if (path === "/api/crypto/sync/ack" && method === "POST") return acknowledgeInbox(request, env, session);
  const modeMatch = path.match(/^\/api\/crypto\/conversations\/([a-f0-9-]{36})\/mode$/i);
  if (modeMatch && method === "GET") {
    const result = await conversationCryptoMode(env, session, modeMatch[1]);
    return result ? json(result) : json({ error: "CONVERSATION_NOT_FOUND" }, 404);
  }
  if (modeMatch && method === "POST") return enableConversationV2(request, env, session, modeMatch[1], now);
  const sessionMatch = path.match(/^\/api\/crypto\/conversations\/([a-f0-9-]{36})\/sessions$/i);
  if (sessionMatch && method === "POST") return registerMegolmSession(request, env, session, sessionMatch[1], now);
  const messageMatch = path.match(/^\/api\/crypto\/conversations\/([a-f0-9-]{36})\/messages$/i);
  if (messageMatch && method === "POST") return sendRoomMessage(request, env, session, messageMatch[1], now, ctx);
  return json({ error: "CRYPTO_ROUTE_NOT_FOUND" }, 404);
}

export { deviceAuthorizationMessage, matrixUserId, parseMatrixUserId };
