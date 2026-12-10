function json(body, status = 200) {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
}

export async function handleStagingTestApi(request, db, session, { url, now = Date.now(), enabled = false }) {
  if (!url.pathname.startsWith("/api/crypto/test/")) return null;
  if (!enabled) return json({ error: "NOT_FOUND" }, 404);
  if (!session?.id) return json({ error: "AUTH_REQUIRED" }, 401);

  let body;
  try { body = await request.json(); } catch { return json({ error: "INVALID_JSON" }, 400); }

  if (url.pathname === "/api/crypto/test/identity" && request.method === "POST") {
    const publicKey = body?.identity_signing_public_key;
    if (typeof publicKey !== "string" || !/^[A-Za-z0-9+/]{86}=$/.test(publicKey) ||
        Buffer.from(publicKey, "base64").length !== 65) {
      return json({ error: "STAGING_IDENTITY_KEY_INVALID" }, 400);
    }
    const current = await db.prepare(
      "SELECT identity_signing_public_key FROM user_keys WHERE user_id=?"
    ).bind(session.id).first();
    if (current?.identity_signing_public_key) {
      if (current.identity_signing_public_key === publicKey) return json({ configured: true, unchanged: true });
      const devices = await db.prepare(
        "SELECT COUNT(*) AS count FROM crypto_devices WHERE user_id=?"
      ).bind(session.id).first();
      if (Number(devices?.count || 0) > 0) {
        return json({ error: "STAGING_IDENTITY_ALREADY_BOUND" }, 409);
      }
    }
    await db.prepare(
      "INSERT INTO user_keys (user_id, identity_public_key, signed_prekey, signed_prekey_signature, key_version, updated_at, identity_signing_public_key, identity_key_signature) VALUES (?, ?, ?, ?, 1, ?, ?, ?) ON CONFLICT (user_id) DO UPDATE SET identity_public_key=EXCLUDED.identity_public_key, signed_prekey=EXCLUDED.signed_prekey, signed_prekey_signature=EXCLUDED.signed_prekey_signature, key_version=1, updated_at=EXCLUDED.updated_at, identity_signing_public_key=EXCLUDED.identity_signing_public_key, identity_key_signature=EXCLUDED.identity_key_signature"
    ).bind(session.id, publicKey, publicKey, "staging-test-only", now, publicKey, "staging-test-only").run();
    return json({ configured: true });
  }

  if (url.pathname === "/api/crypto/test/conversations" && request.method === "POST") {
    const peerUserId = typeof body?.peer_user_id === "string" ? body.peer_user_id.toLowerCase() : "";
    if (!/^[a-z0-9_]{3,32}$/.test(peerUserId)) return json({ error: "PEER_USER_ID_INVALID" }, 400);
    const peer = await db.prepare("SELECT id FROM users WHERE user_id=?").bind(peerUserId).first();
    if (!peer || peer.id === session.id) return json({ error: "PEER_NOT_FOUND" }, 404);

    const conversationId = crypto.randomUUID();
    const [userA, userB] = [session.id, peer.id].sort();
    await db.withTransaction(async (tx) => {
      await tx.prepare(
        "INSERT INTO conversations (id, created_by, created_at, expires_in_seconds) VALUES (?, ?, ?, 3600)"
      ).bind(conversationId, session.id, now).run();
      await tx.prepare(
        "INSERT INTO conversation_members (conversation_id, user_id, joined_at) VALUES (?, ?, ?), (?, ?, ?)"
      ).bind(conversationId, session.id, now, conversationId, peer.id, now).run();
      await tx.prepare(
        "INSERT INTO verified_contact_pairs (user_a_id, user_b_id, verified_at) VALUES (?, ?, ?) ON CONFLICT (user_a_id, user_b_id) DO NOTHING"
      ).bind(userA, userB, now).run();
      await tx.prepare(
        "INSERT INTO conversation_crypto_approvals (conversation_id, user_id, approved_at) VALUES (?, ?, ?), (?, ?, ?)"
      ).bind(conversationId, session.id, now, conversationId, peer.id, now).run();
      await tx.prepare(
        "INSERT INTO conversation_crypto_modes (conversation_id, protocol_version, enabled_by_user_id, enabled_at) VALUES (?, 2, ?, ?)"
      ).bind(conversationId, session.id, now).run();
      await tx.prepare(
        "INSERT INTO crypto_conversation_epochs (conversation_id, epoch, updated_at) VALUES (?, 1, ?)"
      ).bind(conversationId, now).run();
    });
    return json({ conversationId, protocolVersion: 2, peerUserId }, 201);
  }

  return json({ error: "NOT_FOUND" }, 404);
}
