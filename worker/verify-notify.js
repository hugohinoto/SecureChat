// SAS/QR verification notifications, relayed through the existing ChatRoom
// Durable Object (the "voice-signaling" instance).
//
// Security premise: a notification is ONLY a prompt to open the verification
// dialog. It never marks a peer as trusted. Trust still requires the manual
// all-10-emoji SAS match or QR fingerprint match on the receiving device, so
// a malicious or compromised server cannot fake a verified key substitution.
// No D1 rows are written; pending notifications live in DO storage with a
// short TTL and are deleted on delivery or expiry.

export const VERIFY_NOTIFY_TYPES = new Set(["verify:request", "verify:done"]);
export const VERIFY_PENDING_TTL_MS = 5 * 60 * 1000;
export const VERIFY_RATE_WINDOW_MS = 15 * 60 * 1000;
export const VERIFY_RATE_LIMIT = 10;
export const VERIFY_RATE_PAIR_LIMIT = 4;

const USER_ID_PATTERN = /^[a-z0-9_]{3,32}$/;

// Sender identity always comes from the authenticated socket attachment,
// never from the payload. Returns a normalized notice or null.
export function validateVerifyNotice(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
  if (!VERIFY_NOTIFY_TYPES.has(payload.type)) return null;
  if (typeof payload.to !== "string" || !USER_ID_PATTERN.test(payload.to)) return null;
  return { type: payload.type, to: payload.to };
}

export function verifyRateDecision(timestamps, now, limit, windowMs = VERIFY_RATE_WINDOW_MS) {
  const kept = (Array.isArray(timestamps) ? timestamps : [])
    .filter((value) => Number.isFinite(value) && now - value < windowMs);
  if (kept.length >= limit) return { allowed: false, timestamps: kept };
  kept.push(now);
  return { allowed: true, timestamps: kept };
}

function pendingKey(userId) { return "verify-pending:" + userId; }
function rateKey(userId) { return "verify-rate:" + userId; }
function pairRateKey(fromUserId, toUserId) { return "verify-rate-pair:" + fromUserId + ":" + toUserId; }

// deps: { storage, now, socketsFor(userId), isMutualContact(a, b) }
export async function handleVerifyNotice(deps, senderUserId, payload) {
  const notice = validateVerifyNotice(payload);
  if (!notice || notice.to === senderUserId) return { delivered: false, code: "INVALID" };
  if (!await deps.isMutualContact(senderUserId, notice.to)) {
    return { delivered: false, code: "NOT_MUTUAL_CONTACT" };
  }
  const now = deps.now();
  const total = verifyRateDecision(await deps.storage.get(rateKey(senderUserId)), now, VERIFY_RATE_LIMIT);
  if (!total.allowed) return { delivered: false, code: "RATE_LIMITED" };
  const pair = verifyRateDecision(
    await deps.storage.get(pairRateKey(senderUserId, notice.to)), now, VERIFY_RATE_PAIR_LIMIT);
  if (!pair.allowed) return { delivered: false, code: "RATE_LIMITED" };
  await deps.storage.put(rateKey(senderUserId), total.timestamps);
  await deps.storage.put(pairRateKey(senderUserId, notice.to), pair.timestamps);

  const outgoing = JSON.stringify({
    type: notice.type,
    from: senderUserId,
    sentAt: new Date(now).toISOString()
  });
  let delivered = 0;
  for (const socket of deps.socketsFor(notice.to)) {
    try { socket.send(outgoing); delivered += 1; } catch { /* closing socket */ }
  }
  if (delivered === 0) {
    // Short-TTL pending prompt for the next connection; not a history record.
    const pending = (await deps.storage.get(pendingKey(notice.to))) || [];
    const kept = pending.filter((item) => item && item.expiresAt > now).slice(-4);
    kept.push({ type: notice.type, from: senderUserId, expiresAt: now + VERIFY_PENDING_TTL_MS });
    await deps.storage.put(pendingKey(notice.to), kept);
  }
  return { delivered: delivered > 0, queued: delivered === 0 };
}

export async function deliverPendingVerifyNotices(deps, socket, userId) {
  const now = deps.now();
  const pending = await deps.storage.get(pendingKey(userId));
  if (!Array.isArray(pending) || pending.length === 0) return;
  await deps.storage.delete(pendingKey(userId));
  for (const item of pending) {
    if (!item || item.expiresAt <= now || !VERIFY_NOTIFY_TYPES.has(item.type) ||
        typeof item.from !== "string" || !USER_ID_PATTERN.test(item.from)) continue;
    try {
      socket.send(JSON.stringify({ type: item.type, from: item.from, pending: true }));
    } catch { /* closing socket */ }
  }
}

export async function cleanupVerifyState(storage, now) {
  const pending = await storage.list({ prefix: "verify-pending:" });
  for (const [key, items] of pending) {
    const kept = (Array.isArray(items) ? items : []).filter((item) => item && item.expiresAt > now);
    if (kept.length === 0) await storage.delete(key);
    else if (kept.length !== items.length) await storage.put(key, kept);
  }
  for (const prefix of ["verify-rate:", "verify-rate-pair:"]) {
    const buckets = await storage.list({ prefix });
    for (const [key, timestamps] of buckets) {
      const kept = (Array.isArray(timestamps) ? timestamps : [])
        .filter((value) => Number.isFinite(value) && now - value < VERIFY_RATE_WINDOW_MS);
      if (kept.length === 0) await storage.delete(key);
      else if (kept.length !== timestamps.length) await storage.put(key, kept);
    }
  }
}

export async function nextVerifyExpiry(storage, now) {
  const pending = await storage.list({ prefix: "verify-pending:" });
  let next = null;
  for (const items of pending.values()) {
    for (const item of Array.isArray(items) ? items : []) {
      if (item && item.expiresAt > now && (next === null || item.expiresAt < next)) {
        next = item.expiresAt;
      }
    }
  }
  return next;
}
