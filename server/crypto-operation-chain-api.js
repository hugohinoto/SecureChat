import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import {
  acceptOperationChain,
  decodeOperationSignature,
  operationHash,
  validateOperationShape
} from "../worker/crypto-operation-chain.js";

const DEVICE_ID_PATTERN = /^[A-Za-z0-9._=-]{8,64}$/;
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const HASH_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const SESSION_ID_PATTERN = /^[A-Za-z0-9+/_-]{8,128}$/;

function json(body, status = 200) {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
}

function decodeDeviceKey(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/_-]{43}=?$/.test(value)) return null;
  try {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const bytes = Buffer.from(normalized, "base64");
    return bytes.length === 32 ? new Uint8Array(bytes) : null;
  } catch {
    return null;
  }
}

function tokenHash(token) {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

function constantTimeHexEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string" ||
      !/^[a-f0-9]{64}$/i.test(left) || !/^[a-f0-9]{64}$/i.test(right)) return false;
  return timingSafeEqual(Buffer.from(left, "hex"), Buffer.from(right, "hex"));
}

async function authenticatedDevice(db, request, session) {
  const deviceId = request.headers.get("X-SecureChat-Device") || "";
  const token = request.headers.get("X-SecureChat-Device-Token") || "";
  if (!DEVICE_ID_PATTERN.test(deviceId) || !TOKEN_PATTERN.test(token)) return null;

  const row = await db.prepare(
    "SELECT device_keys_json, approved_at, revoked_at, device_auth_token_hash FROM crypto_devices WHERE user_id=? AND device_id=?"
  ).bind(session.id, deviceId).first();
  if (!row || (row.revoked_at !== null && row.revoked_at !== undefined) ||
      row.approved_at === null || row.approved_at === undefined ||
      !constantTimeHexEqual(row.device_auth_token_hash, tokenHash(token))) return null;

  let deviceKeys;
  try { deviceKeys = JSON.parse(row.device_keys_json); } catch { return null; }
  const publicKeyBytes = decodeDeviceKey(deviceKeys?.keys?.["ed25519:" + deviceId]);
  if (!publicKeyBytes) return null;
  return { deviceId, publicKeyBytes };
}

export async function handleOperationChainApi(request, db, session, {
  url,
  now = Date.now(),
  serverId = "securechat-staging"
}) {
  const path = url.pathname;
  if (path !== "/api/crypto/operation-chains" &&
      !path.startsWith("/api/crypto/operation-chains/")) return null;
  if (!session?.id) return json({ error: "AUTH_REQUIRED" }, 401);

  const device = await authenticatedDevice(db, request, session);
  if (!device) return json({ error: "CRYPTO_DEVICE_NOT_REGISTERED" }, 409);

  if (path === "/api/crypto/operation-chains" && request.method === "POST") {
    let body;
    try { body = await request.json(); } catch { return json({ error: "INVALID_JSON" }, 400); }
    if (!body || typeof body !== "object" || Array.isArray(body) ||
        typeof body.chain_id !== "string" || !/^[A-Za-z0-9_-]{16,128}$/.test(body.chain_id) ||
        typeof body.initial_head_hash !== "string" || !HASH_PATTERN.test(body.initial_head_hash)) {
      return json({ error: "CRYPTO_OPERATION_CHAIN_INVALID" }, 400);
    }
    const result = await db.prepare(
      "INSERT INTO crypto_operation_chains (chain_id, user_id, device_id, generation, head_index, head_hash, status, created_at, updated_at) VALUES (?, ?, ?, 1, 0, ?, 'active', ?, ?) ON CONFLICT (chain_id) DO NOTHING"
    ).bind(body.chain_id, session.id, device.deviceId, body.initial_head_hash, now, now).run();
    const existing = Number(result.meta?.changes || 0) === 1 ? null : await db.prepare(
      "SELECT user_id, device_id, generation, head_index, head_hash, status FROM crypto_operation_chains WHERE chain_id=?"
    ).bind(body.chain_id).first();
    if (existing && (existing.user_id !== session.id || existing.device_id !== device.deviceId)) {
      return json({ error: "CRYPTO_OPERATION_CHAIN_EXISTS" }, 409);
    }
    const chain = existing || {
      generation: 1,
      head_index: 0,
      head_hash: body.initial_head_hash,
      status: "active"
    };
    return json({
      created: !existing,
      chainId: body.chain_id,
      generation: Number(chain.generation),
      headIndex: Number(chain.head_index),
      headHash: chain.head_hash,
      status: chain.status
    }, existing ? 200 : 201);
  }

  const stateMatch = path.match(/^\/api\/crypto\/operation-chains\/([A-Za-z0-9_-]{16,128})$/);
  if (stateMatch && request.method === "GET") {
    const chain = await db.prepare(
      "SELECT generation, head_index, head_hash, status FROM crypto_operation_chains WHERE chain_id=? AND user_id=? AND device_id=?"
    ).bind(stateMatch[1], session.id, device.deviceId).first();
    if (!chain) return json({ error: "CHAIN_NOT_FOUND" }, 404);
    return json({
      chainId: stateMatch[1],
      generation: Number(chain.generation),
      headIndex: Number(chain.head_index),
      headHash: chain.head_hash,
      status: chain.status
    });
  }

  const match = path.match(/^\/api\/crypto\/operation-chains\/([A-Za-z0-9_-]{16,128})\/operations$/);
  if (!match || request.method !== "POST") return json({ error: "NOT_FOUND" }, 404);
  let body;
  try { body = await request.json(); } catch { return json({ error: "INVALID_JSON" }, 400); }
  const op = body?.operation;
  const signatureBytes = decodeOperationSignature(body?.signature);
  if (!validateOperationShape(op) || op.chain_id !== match[1] || !signatureBytes ||
      op.server_id !== serverId || op.operation_type !== "megolm-session-register" ||
      !SESSION_ID_PATTERN.test(op.session_id) || !HASH_PATTERN.test(op.session_key_commitment)) {
    return json({ error: "CRYPTO_OPERATION_INVALID" }, 400);
  }

  try {
    const outcome = await db.withTransaction(async (tx) => {
      // Lock device first, matching the Worker revocation order (device, then
      // conversation epoch) so a revoked device cannot win a racing operation.
      const activeDevice = await tx.prepare(
        "SELECT approved_at, revoked_at, device_auth_token_hash FROM crypto_devices WHERE user_id=? AND device_id=? FOR UPDATE"
      ).bind(session.id, device.deviceId).first();
      const suppliedToken = request.headers.get("X-SecureChat-Device-Token") || "";
      if (!activeDevice || activeDevice.revoked_at !== null && activeDevice.revoked_at !== undefined ||
          activeDevice.approved_at === null || activeDevice.approved_at === undefined ||
          !constantTimeHexEqual(activeDevice.device_auth_token_hash, tokenHash(suppliedToken))) {
        throw Object.assign(new Error("CRYPTO_DEVICE_NOT_REGISTERED"), { code: "CRYPTO_DEVICE_NOT_REGISTERED" });
      }

      // Serialize with conversation revocation and bind the operation to the
      // exact epoch used by the local crypto machine.
      const epoch = await tx.prepare(
        "SELECT epoch FROM crypto_conversation_epochs WHERE conversation_id=? FOR UPDATE"
      ).bind(op.conversation_id).first();
      if (!epoch || Number(epoch.epoch) !== Number(op.conversation_epoch)) {
        throw Object.assign(new Error("CRYPTO_MEGOLM_SESSION_STALE"), { code: "CRYPTO_MEGOLM_SESSION_STALE" });
      }
      const membership = await tx.prepare(
        "SELECT 1 AS ok FROM conversation_members WHERE conversation_id=? AND user_id=?"
      ).bind(op.conversation_id, session.id).first();
      if (!membership) throw Object.assign(new Error("CONVERSATION_NOT_FOUND"), { code: "CONVERSATION_NOT_FOUND" });
      const mode = await tx.prepare(
        "SELECT protocol_version FROM conversation_crypto_modes WHERE conversation_id=?"
      ).bind(op.conversation_id).first();
      if (Number(mode?.protocol_version || 1) !== 2) {
        throw Object.assign(new Error("CRYPTO_PROTOCOL_NOT_ENABLED"), { code: "CRYPTO_PROTOCOL_NOT_ENABLED" });
      }
      const chain = await tx.prepare(
        "SELECT chain_id FROM crypto_operation_chains WHERE chain_id=? AND user_id=? AND device_id=? AND status='active'"
      ).bind(op.chain_id, session.id, device.deviceId).first();
      if (!chain) throw Object.assign(new Error("CHAIN_NOT_ACTIVE"), { code: "CHAIN_NOT_ACTIVE" });

      const accepted = await acceptOperationChain(tx, {
        op,
        publicKeyBytes: device.publicKeyBytes,
        signatureBytes,
        serverId
      });
      if (!accepted.accepted) {
        throw Object.assign(new Error(accepted.reason), { code: accepted.reason, chainRejected: true });
      }

      const digest = await operationHash(op);
      const event = await tx.prepare(
        "INSERT INTO crypto_operation_chain_events (chain_id, generation, operation_index, operation_hash, operation_json, signature, accepted_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
      ).bind(op.chain_id, op.generation, op.index, digest, JSON.stringify(op), body.signature, now).run();
      if (Number(event.meta?.changes || 0) !== 1) {
        throw Object.assign(new Error("CHAIN_EVENT_CONFLICT"), { code: "CHAIN_EVENT_CONFLICT" });
      }

      const registrationToken = randomUUID();
      const tombstone = await tx.prepare(
        "INSERT INTO crypto_megolm_session_ids (sender_user_id, sender_device_id, session_id, conversation_id, first_registered_at, registration_token) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (sender_user_id, sender_device_id, session_id) DO NOTHING"
      ).bind(session.id, device.deviceId, op.session_id, op.conversation_id, now, registrationToken).run();
      if (Number(tombstone.meta?.changes || 0) !== 1) {
        throw Object.assign(new Error("CRYPTO_MEGOLM_SESSION_STALE_OR_REUSED"), { code: "CRYPTO_MEGOLM_SESSION_STALE_OR_REUSED" });
      }

      const registration = await tx.prepare(
        "INSERT INTO crypto_megolm_sessions (conversation_id, sender_user_id, sender_device_id, session_id, epoch, registered_at, operation_hash, session_key_commitment) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
      ).bind(op.conversation_id, session.id, device.deviceId, op.session_id,
        op.conversation_epoch, now, digest, op.session_key_commitment).run();
      if (Number(registration.meta?.changes || 0) !== 1) {
        throw Object.assign(new Error("CRYPTO_MEGOLM_SESSION_REGISTRATION_FAILED"), { code: "CRYPTO_MEGOLM_SESSION_REGISTRATION_FAILED" });
      }
      return { digest };
    });

    return json({
      accepted: true,
      registered: true,
      chainId: op.chain_id,
      generation: op.generation,
      index: op.index,
      headHash: outcome.digest,
      sessionId: op.session_id,
      epoch: op.conversation_epoch
    }, 201);
  } catch (error) {
    if (error.chainRejected) return json({ error: error.code }, 409);
    const known = new Set([
      "CRYPTO_MEGOLM_SESSION_STALE",
      "CRYPTO_MEGOLM_SESSION_STALE_OR_REUSED",
      "CRYPTO_PROTOCOL_NOT_ENABLED",
      "CONVERSATION_NOT_FOUND"
    ]);
    if (known.has(error.code)) {
      return json({ error: error.code }, error.code === "CONVERSATION_NOT_FOUND" ? 404 : 409);
    }
    console.error("Operation chain transaction failed:", error.code ?? error.name);
    return json({ error: "CRYPTO_OPERATION_CHAIN_UNAVAILABLE" }, 503);
  }
}
