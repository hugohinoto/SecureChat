import { buildPushPayload } from "@block65/webcrypto-web-push";

const encoder = new TextEncoder();

async function hashEndpoint(endpoint) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(endpoint));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function validPushEndpoint(value) {
  if (typeof value !== "string" || value.length > 2048) return false;
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password || url.port) return false;
    const host = url.hostname.toLowerCase();
    return host === "fcm.googleapis.com" ||
      host === "updates.push.services.mozilla.com" ||
      host === "push.services.mozilla.com" ||
      host.endsWith(".push.apple.com") ||
      host === "web.push.apple.com" ||
      host === "notify.windows.com" ||
      host.endsWith(".notify.windows.com");
  } catch {
    return false;
  }
}

function validKey(value, expectedLength) {
  return typeof value === "string" &&
    value.length === expectedLength &&
    /^[A-Za-z0-9_-]+$/.test(value);
}

export async function handlePushApi(request, env, session, { url, now = Date.now(), sameOrigin, readJson }) {
  const path = url.pathname;
  const method = request.method;
  if (!path.startsWith("/api/push/")) return null;

  if (path === "/api/push/public-key" && method === "GET") {
    if (typeof env.VAPID_PUBLIC_KEY !== "string" || !/^[A-Za-z0-9_-]{87}$/.test(env.VAPID_PUBLIC_KEY)) return Response.json({ error: "PUSH_NOT_CONFIGURED" }, { status: 503, headers: { "Cache-Control": "no-store" } });
    return Response.json({ publicKey: env.VAPID_PUBLIC_KEY }, { headers: { "Cache-Control": "no-store" } });
  }

  if (path !== "/api/push/subscriptions") return Response.json({ error: "NOT_FOUND" }, { status: 404 });
  if (method !== "POST" && method !== "DELETE") return Response.json({ error: "METHOD_NOT_ALLOWED" }, { status: 405, headers: { Allow: "POST, DELETE" } });
  if (!sameOrigin(request)) return Response.json({ error: "ORIGIN_REJECTED" }, { status: 403 });

  let body;
  try { body = await readJson(request); } catch (error) {
    return Response.json({ error: error.message || "INVALID_BODY" }, { status: 400 });
  }
  const endpoint = body?.endpoint;
  if (!validPushEndpoint(endpoint)) return Response.json({ error: "INVALID_PUSH_ENDPOINT" }, { status: 400 });
  const endpointHash = await hashEndpoint(endpoint);

  if (method === "DELETE") {
    await env.DB.prepare("DELETE FROM web_push_subscriptions WHERE endpoint_hash=? AND user_id=?")
      .bind(endpointHash, session.id).run();
    return new Response(null, { status: 204, headers: { "Cache-Control": "no-store" } });
  }

  const p256dh = body?.keys?.p256dh;
  const auth = body?.keys?.auth;
  if (!validKey(p256dh, 87) || !validKey(auth, 22)) {
    return Response.json({ error: "INVALID_PUSH_KEYS" }, { status: 400 });
  }
  const count = await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM web_push_subscriptions WHERE user_id=? AND revoked_at IS NULL"
  ).bind(session.id).first();
  const existing = await env.DB.prepare(
    "SELECT user_id FROM web_push_subscriptions WHERE endpoint_hash=?"
  ).bind(endpointHash).first();
  if (existing && existing.user_id !== session.id) {
    return Response.json({ error: "PUSH_ENDPOINT_ALREADY_REGISTERED" }, { status: 409 });
  }
  if (!existing && Number(count?.count || 0) >= 10) {
    return Response.json({ error: "PUSH_DEVICE_LIMIT" }, { status: 429 });
  }
  const inserted = await env.DB.prepare(
    "INSERT INTO web_push_subscriptions (endpoint_hash, user_id, endpoint, p256dh, auth, created_at, updated_at, revoked_at) SELECT ?, ?, ?, ?, ?, ?, ?, NULL WHERE EXISTS (SELECT 1 FROM web_push_subscriptions WHERE endpoint_hash=? AND user_id=?) OR (SELECT COUNT(*) FROM web_push_subscriptions WHERE user_id=? AND revoked_at IS NULL) < 10 ON CONFLICT(endpoint_hash) DO UPDATE SET user_id=excluded.user_id, endpoint=excluded.endpoint, p256dh=excluded.p256dh, auth=excluded.auth, updated_at=excluded.updated_at, revoked_at=NULL WHERE web_push_subscriptions.user_id=excluded.user_id"
  ).bind(endpointHash, session.id, endpoint, p256dh, auth, now, now, endpointHash, session.id, session.id).run();
  if (inserted?.meta?.changes !== 1) {
    return Response.json({ error: "PUSH_DEVICE_LIMIT" }, { status: 429 });
  }
  return Response.json({ subscribed: true }, { status: 201, headers: { "Cache-Control": "no-store" } });
}

// Incoming-call wake-up. The payload intentionally contains no caller
// identity; the client fetches the pending invite over the authenticated
// signaling socket after opening the app (Push-tap-to-answer).
export async function sendCallPushToUser(env, userId, callId) {
  const subject = env.VAPID_SUBJECT || "https://securechat.hugohinoto.workers.dev/";
  const publicKey = env.VAPID_PUBLIC_KEY;
  const privateKey = env.VAPID_PRIVATE_KEY;
  if (!subject || !publicKey || !privateKey) return;
  const rows = await env.DB.prepare(
    "SELECT endpoint_hash, endpoint, p256dh, auth FROM web_push_subscriptions WHERE user_id=? AND revoked_at IS NULL"
  ).bind(userId).all();
  await Promise.allSettled((rows.results || []).map(async (row) => {
    try {
      const subscription = {
        endpoint: row.endpoint,
        expirationTime: null,
        keys: { p256dh: row.p256dh, auth: row.auth }
      };
      const payload = await buildPushPayload({
        data: JSON.stringify({
          title: "SecureChat — 音声通話の着信",
          body: "着信があります。タップして応答してください。",
          url: "/#voice-call=" + encodeURIComponent(callId),
          tag: "securechat-voice-" + callId
        }),
        options: { ttl: 45, urgency: "high" }
      }, subscription, { subject, publicKey, privateKey });
      const response = await fetch(row.endpoint, payload);
      if (response.status === 404 || response.status === 410) {
        await env.DB.prepare(
          "UPDATE web_push_subscriptions SET revoked_at=?, updated_at=? WHERE endpoint_hash=?"
        ).bind(Date.now(), Date.now(), row.endpoint_hash).run();
      }
    } catch {
      console.warn("Web Push call delivery failed");
    }
  }));
}

export async function sendPushToUser(env, userId, conversationId) {
  const subject = env.VAPID_SUBJECT || "https://securechat.hugohinoto.workers.dev/";
  const publicKey = env.VAPID_PUBLIC_KEY;
  const privateKey = env.VAPID_PRIVATE_KEY;
  if (!subject || !publicKey || !privateKey) return;

  const rows = await env.DB.prepare(
    "SELECT endpoint_hash, endpoint, p256dh, auth FROM web_push_subscriptions WHERE user_id=? AND revoked_at IS NULL"
  ).bind(userId).all();

  await Promise.allSettled((rows.results || []).map(async (row) => {
    try {
      const subscription = {
        endpoint: row.endpoint,
        expirationTime: null,
        keys: { p256dh: row.p256dh, auth: row.auth }
      };
      const payload = await buildPushPayload({
        data: JSON.stringify({
          title: "SecureChat — 新着メッセージ",
          body: "新しいメッセージがあります。",
          url: conversationId ? "/#conversation=" + encodeURIComponent(conversationId) : "/",
          tag: "securechat-" + conversationId
        }),
        options: { ttl: 60 * 60 }
      }, subscription, { subject, publicKey, privateKey });
      const response = await fetch(row.endpoint, payload);
      if (response.status === 404 || response.status === 410) {
        await env.DB.prepare(
          "UPDATE web_push_subscriptions SET revoked_at=?, updated_at=? WHERE endpoint_hash=?"
        ).bind(Date.now(), Date.now(), row.endpoint_hash).run();
      } else if (!response.ok) {
        throw new Error("PUSH_DELIVERY_FAILED_" + response.status);
      } else {
        await env.DB.prepare(
          "UPDATE web_push_subscriptions SET updated_at=? WHERE endpoint_hash=?"
        ).bind(Date.now(), row.endpoint_hash).run();
      }
    } catch (error) {
      console.warn("Web Push delivery failed");
    }
  }));
}
