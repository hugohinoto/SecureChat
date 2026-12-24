// SecureChat 1:1 voice calls (MVP).
//
// Encryption premise (non-negotiable): audio flows peer-to-peer over
// DTLS-SRTP. The server and any TURN relay only ever see SRTP ciphertext.
// Signaling payloads (SDP / ICE) are signed by the sender's account signing
// key and verified by the receiving client against its SAS/QR-verified pin,
// so a compromised signaling path cannot substitute DTLS fingerprints.
//
// This module contains the feature flag, the ICE-server credential API and
// the signaling state machine that runs inside the existing ChatRoom
// Durable Object (a dedicated "voice-signaling" instance). No call history
// is written to D1; the only persisted state is short-lived signaling state
// in Durable Object storage, deleted on answer/reject/end/expiry.

export const VOICE_SIGNAL_TYPES = new Set([
  "voice:invite",
  "voice:answer",
  "voice:reject",
  "voice:cancel",
  "voice:end",
  "voice:ice"
]);

const USER_ID_PATTERN = /^[a-z0-9_]{3,32}$/;
const CALL_ID_PATTERN = /^[A-Za-z0-9_-]{16,64}$/;
// SDP for audio-only calls is a few KB. Cap generously but firmly so the
// signaling channel cannot be used as a bulk data pipe.
const MAX_SDP_LENGTH = 16 * 1024;
const MAX_ICE_CANDIDATE_LENGTH = 1024;
const MAX_SIGNATURE_LENGTH = 256;

// Ringing invites expire quickly; an answered call record only exists to
// enforce one-call-at-a-time and is refreshed by client heartbeats via ICE
// or end messages. It is not a history record.
export const VOICE_RING_TTL_MS = 45 * 1000;
export const VOICE_ACTIVE_TTL_MS = 4 * 60 * 60 * 1000;

// Invite spam limits (per caller, sliding window kept in DO storage).
export const VOICE_INVITE_WINDOW_MS = 15 * 60 * 1000;
export const VOICE_INVITE_LIMIT = 10;
export const VOICE_INVITE_PAIR_LIMIT = 4;

// TURN credential issuance budget. Cloudflare TURN includes 1,000 GB/month
// of egress; beyond that it bills automatically. Egress itself cannot be
// metered from here, so issuance is capped as a proxy (each credential is
// short-lived) and SECURECHAT_VOICE_TURN_DISABLED=1 is the kill switch.
// Operators must also set a Cloudflare usage alert; see the PR description.
export const VOICE_TURN_CREDENTIAL_TTL_SECONDS = 3600;
const DEFAULT_TURN_MONTHLY_CREDENTIAL_LIMIT = 10000;

export function voiceMode(env) {
  const mode = env?.SECURECHAT_VOICE_MODE;
  return mode === "beta" || mode === "on" ? mode : "off";
}

export function voiceEnabledFor(env, userId) {
  const mode = voiceMode(env);
  if (mode === "on") return true;
  if (mode !== "beta" || typeof userId !== "string") return false;
  const allowlist = String(env?.SECURECHAT_VOICE_BETA_USERS || "")
    .split(",")
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean);
  // "*" opens the beta to every user (trial offering); a named list keeps
  // the beta restricted. Rollback is SECURECHAT_VOICE_MODE=off either way.
  return allowlist.includes("*") || allowlist.includes(userId.toLowerCase());
}

export function turnConfigured(env) {
  return typeof env?.TURN_KEY_ID === "string" && env.TURN_KEY_ID.length > 0 &&
    typeof env?.TURN_KEY_API_TOKEN === "string" && env.TURN_KEY_API_TOKEN.length > 0 &&
    env?.SECURECHAT_VOICE_TURN_DISABLED !== "1";
}

function validSignature(value) {
  return typeof value === "string" && value.length >= 40 &&
    value.length <= MAX_SIGNATURE_LENGTH && /^[A-Za-z0-9+/=_-]+$/.test(value);
}

// Validate an inbound signaling payload. Returns a normalized signal or
// null. The sender identity always comes from the authenticated socket
// attachment, never from the payload.
export function validateVoiceSignal(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
  if (!VOICE_SIGNAL_TYPES.has(payload.type)) return null;
  if (typeof payload.callId !== "string" || !CALL_ID_PATTERN.test(payload.callId)) return null;
  const signal = { type: payload.type, callId: payload.callId };
  if (payload.type === "voice:invite") {
    if (typeof payload.to !== "string" || !USER_ID_PATTERN.test(payload.to)) return null;
    if (typeof payload.sdp !== "string" || payload.sdp.length < 20 ||
        payload.sdp.length > MAX_SDP_LENGTH) return null;
    if (!validSignature(payload.signature)) return null;
    signal.to = payload.to;
    signal.sdp = payload.sdp;
    signal.signature = payload.signature;
  } else if (payload.type === "voice:answer") {
    if (typeof payload.sdp !== "string" || payload.sdp.length < 20 ||
        payload.sdp.length > MAX_SDP_LENGTH) return null;
    if (!validSignature(payload.signature)) return null;
    signal.sdp = payload.sdp;
    signal.signature = payload.signature;
  } else if (payload.type === "voice:ice") {
    if (typeof payload.candidate !== "string" ||
        payload.candidate.length > MAX_ICE_CANDIDATE_LENGTH) return null;
    if (!validSignature(payload.signature)) return null;
    signal.candidate = payload.candidate;
    signal.signature = payload.signature;
    if (typeof payload.sdpMid === "string" && payload.sdpMid.length <= 32) {
      signal.sdpMid = payload.sdpMid;
    }
    if (Number.isInteger(payload.sdpMLineIndex) &&
        payload.sdpMLineIndex >= 0 && payload.sdpMLineIndex <= 16) {
      signal.sdpMLineIndex = payload.sdpMLineIndex;
    }
  }
  return signal;
}

// Sliding-window invite rate decision. `timestamps` are previous invite
// times for the same bucket; returns the pruned list and whether this
// invite is allowed.
export function inviteRateDecision(timestamps, now, limit, windowMs = VOICE_INVITE_WINDOW_MS) {
  const kept = (Array.isArray(timestamps) ? timestamps : [])
    .filter((value) => Number.isFinite(value) && now - value < windowMs);
  if (kept.length >= limit) return { allowed: false, timestamps: kept };
  kept.push(now);
  return { allowed: true, timestamps: kept };
}

function json(data, status = 200) {
  return Response.json(data, { status, headers: { "Cache-Control": "no-store" } });
}

// HTTP API: GET /api/voice/config, POST /api/voice/ice-servers.
// Called only for authenticated sessions (see worker/index.js routing).
export async function handleVoiceApi(request, env, session, { url, checkRateLimit }) {
  const path = url.pathname;
  if (!path.startsWith("/api/voice/")) return null;
  const enabled = voiceEnabledFor(env, session.user_id);

  if (path === "/api/voice/config" && request.method === "GET") {
    return json({
      mode: voiceMode(env),
      enabled,
      turnConfigured: turnConfigured(env)
    });
  }

  if (path === "/api/voice/ice-servers" && request.method === "POST") {
    if (!enabled) return json({ error: "VOICE_DISABLED" }, 404);
    if (!await checkRateLimit(env, request, "voice-ice-servers", 30, session.id) ||
        !await checkRateLimit(env, request, "voice-ice-servers-user", 30, session.id, { subjectOnly: true })) {
      return json({ error: "RATE_LIMITED" }, 429);
    }
    const stunOnly = {
      iceServers: [{ urls: ["stun:stun.cloudflare.com:3478", "stun:stun.cloudflare.com:443"] }],
      turn: false
    };
    // Fail soft to STUN-only when TURN is unconfigured or disabled: calls
    // still work on most networks, and no surprise egress billing can occur.
    if (!turnConfigured(env)) return json(stunOnly);

    // Monthly issuance cap, counted in the signaling DO so no D1 rows are
    // written for calls. If the counter is unavailable, fail closed for
    // TURN (STUN still works) rather than issuing unbounded credentials.
    try {
      const stub = env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName("voice-signaling"));
      const budget = await stub.fetch("https://voice.internal/voice/turn-budget", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ limit: turnMonthlyCredentialLimit(env) })
      });
      const budgetData = await budget.json().catch(() => null);
      if (!budget.ok || !budgetData?.allowed) {
        return json({ ...stunOnly, turnBudgetExhausted: true });
      }
    } catch {
      return json(stunOnly);
    }

    try {
      const response = await fetch(
        `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(env.TURN_KEY_ID)}/credentials/generate-ice-servers`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${env.TURN_KEY_API_TOKEN}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({ ttl: VOICE_TURN_CREDENTIAL_TTL_SECONDS })
        }
      );
      if (!response.ok) return json(stunOnly);
      const data = await response.json().catch(() => null);
      if (!Array.isArray(data?.iceServers) || data.iceServers.length === 0) {
        return json(stunOnly);
      }
      return json({ iceServers: data.iceServers, turn: true });
    } catch {
      return json(stunOnly);
    }
  }

  return json({ error: "NOT_FOUND" }, 404);
}

export function turnMonthlyCredentialLimit(env) {
  const parsed = Number.parseInt(env?.SECURECHAT_VOICE_TURN_MONTHLY_CREDENTIAL_LIMIT, 10);
  return Number.isSafeInteger(parsed) && parsed > 0
    ? parsed
    : DEFAULT_TURN_MONTHLY_CREDENTIAL_LIMIT;
}

// ---------------------------------------------------------------------------
// Signaling state machine (runs inside the ChatRoom Durable Object).
//
// deps:
//   storage            - DO storage (get/put/delete/list)
//   socketsFor(userId) - live voice sockets for a user
//   isMutualContact(aUserId, bUserId) -> Promise<boolean>
//   notifyIncomingCall(calleeUserId, callId) -> Promise<void> (Web Push)
//   now()              - clock, injectable for tests
//
// The verified-pin (SAS/QR) gate is enforced by both clients: the caller
// checks before inviting and the callee checks before ringing, and both
// verify SDP/ICE signatures against the pinned account signing key. The
// server additionally requires a mutual verified contact pair so signaling
// cannot be used to reach arbitrary users.
// ---------------------------------------------------------------------------

const CALL_PREFIX = "voice-call:";
const RATE_PREFIX = "voice-rate:";

function send(socket, payload) {
  try { socket.send(JSON.stringify(payload)); } catch { /* closing socket */ }
}

function sendError(socket, callId, code) {
  send(socket, { type: "voice:error", callId: callId || null, code });
}

async function listCalls(storage) {
  const entries = await storage.list({ prefix: CALL_PREFIX });
  return [...entries.entries()].map(([key, value]) => ({ key, ...value }));
}

async function pruneExpiredCalls(storage, now) {
  const calls = await listCalls(storage);
  const live = [];
  for (const call of calls) {
    if (!call.expiresAt || call.expiresAt <= now) {
      await storage.delete(call.key);
    } else {
      live.push(call);
    }
  }
  return live;
}

export async function handleVoiceSignal(deps, socket, fromUserId, payload) {
  const now = deps.now();
  const signal = validateVoiceSignal(payload);
  if (!signal) {
    sendError(socket, typeof payload?.callId === "string" ? payload.callId : null, "INVALID_SIGNAL");
    return;
  }
  const storage = deps.storage;

  if (signal.type === "voice:invite") {
    if (signal.to === fromUserId) {
      sendError(socket, signal.callId, "SELF_CALL");
      return;
    }
    if (!await deps.isMutualContact(fromUserId, signal.to)) {
      sendError(socket, signal.callId, "CONTACT_REQUIRED");
      return;
    }
    const live = await pruneExpiredCalls(storage, now);
    const busy = live.some((call) =>
      call.caller === fromUserId || call.callee === fromUserId ||
      call.caller === signal.to || call.callee === signal.to);
    if (busy) {
      sendError(socket, signal.callId, "BUSY");
      return;
    }
    // Invite spam limits: per caller and per caller->callee pair.
    for (const [bucket, limit] of [
      [RATE_PREFIX + fromUserId, VOICE_INVITE_LIMIT],
      [RATE_PREFIX + fromUserId + ">" + signal.to, VOICE_INVITE_PAIR_LIMIT]
    ]) {
      const decision = inviteRateDecision(await storage.get(bucket), now, limit);
      await storage.put(bucket, decision.timestamps);
      if (!decision.allowed) {
        sendError(socket, signal.callId, "RATE_LIMITED");
        return;
      }
    }
    const call = {
      callId: signal.callId,
      caller: fromUserId,
      callee: signal.to,
      state: "ringing",
      sdp: signal.sdp,
      signature: signal.signature,
      createdAt: now,
      expiresAt: now + VOICE_RING_TTL_MS
    };
    await storage.put(CALL_PREFIX + signal.callId, call);
    const calleeSockets = deps.socketsFor(signal.to);
    for (const peer of calleeSockets) {
      send(peer, {
        type: "voice:incoming",
        callId: signal.callId,
        from: fromUserId,
        sdp: signal.sdp,
        signature: signal.signature,
        expiresAt: call.expiresAt
      });
    }
    if (calleeSockets.length === 0) {
      // No live tab: wake the callee with Web Push. The payload carries no
      // caller identity; after opening the app the client connects and the
      // pending invite above is delivered (see deliverPendingInvites).
      await deps.notifyIncomingCall(signal.to, signal.callId).catch(() => {});
    }
    send(socket, { type: "voice:ringing", callId: signal.callId, expiresAt: call.expiresAt });
    return;
  }

  const key = CALL_PREFIX + signal.callId;
  const call = await storage.get(key);
  if (!call || call.expiresAt <= now) {
    if (call) await storage.delete(key);
    sendError(socket, signal.callId, "CALL_NOT_FOUND");
    return;
  }
  const isCaller = call.caller === fromUserId;
  const isCallee = call.callee === fromUserId;
  if (!isCaller && !isCallee) {
    sendError(socket, signal.callId, "NOT_PARTICIPANT");
    return;
  }
  const peerUserId = isCaller ? call.callee : call.caller;
  const relay = (message) => {
    for (const peer of deps.socketsFor(peerUserId)) send(peer, message);
  };

  if (signal.type === "voice:answer") {
    if (!isCallee || call.state !== "ringing") {
      sendError(socket, signal.callId, "INVALID_STATE");
      return;
    }
    // The stored offer is no longer needed once answered; drop the SDP.
    await storage.put(key, {
      callId: call.callId,
      caller: call.caller,
      callee: call.callee,
      state: "active",
      createdAt: call.createdAt,
      expiresAt: now + VOICE_ACTIVE_TTL_MS
    });
    relay({
      type: "voice:answer",
      callId: signal.callId,
      from: fromUserId,
      sdp: signal.sdp,
      signature: signal.signature
    });
    return;
  }

  if (signal.type === "voice:ice") {
    relay({
      type: "voice:ice",
      callId: signal.callId,
      from: fromUserId,
      candidate: signal.candidate,
      signature: signal.signature,
      ...(signal.sdpMid ? { sdpMid: signal.sdpMid } : {}),
      ...(Number.isInteger(signal.sdpMLineIndex)
        ? { sdpMLineIndex: signal.sdpMLineIndex } : {})
    });
    return;
  }

  // reject (callee, ringing), cancel (caller, ringing), end (either).
  if (signal.type === "voice:reject" && (!isCallee || call.state !== "ringing")) {
    sendError(socket, signal.callId, "INVALID_STATE");
    return;
  }
  if (signal.type === "voice:cancel" && (!isCaller || call.state !== "ringing")) {
    sendError(socket, signal.callId, "INVALID_STATE");
    return;
  }
  await storage.delete(key);
  relay({ type: signal.type, callId: signal.callId, from: fromUserId });
}

// When a client (re)connects its signaling socket, deliver any ringing
// invites addressed to it. This is what makes Push-tap-to-answer work: the
// offer is held briefly in DO storage and handed over on connect.
export async function deliverPendingInvites(deps, socket, userId) {
  const now = deps.now();
  const live = await pruneExpiredCalls(deps.storage, now);
  for (const call of live) {
    if (call.callee === userId && call.state === "ringing") {
      send(socket, {
        type: "voice:incoming",
        callId: call.callId,
        from: call.caller,
        sdp: call.sdp,
        signature: call.signature,
        expiresAt: call.expiresAt
      });
    }
  }
}

// Alarm-time cleanup: expired call records and stale rate buckets.
export async function cleanupVoiceState(storage, now) {
  await pruneExpiredCalls(storage, now);
  const buckets = await storage.list({ prefix: RATE_PREFIX });
  for (const [key, timestamps] of buckets.entries()) {
    const kept = (Array.isArray(timestamps) ? timestamps : [])
      .filter((value) => Number.isFinite(value) && now - value < VOICE_INVITE_WINDOW_MS);
    if (kept.length === 0) await storage.delete(key);
    else if (kept.length !== timestamps.length) await storage.put(key, kept);
  }
}

export async function nextVoiceExpiry(storage, now) {
  const calls = await listCalls(storage);
  const expiries = calls
    .map((call) => call.expiresAt)
    .filter((value) => Number.isFinite(value) && value > now);
  return expiries.length ? Math.min(...expiries) : null;
}

// Monthly TURN credential budget counter (DO storage, no D1 writes).
export async function consumeTurnBudget(storage, limit, now) {
  const month = new Date(now).toISOString().slice(0, 7);
  const key = "voice-turn-budget:" + month;
  const used = Number(await storage.get(key)) || 0;
  if (used >= limit) return { allowed: false, used, limit };
  await storage.put(key, used + 1);
  return { allowed: true, used: used + 1, limit };
}
