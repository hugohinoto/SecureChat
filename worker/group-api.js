// Group conversations (Crypto v2 only).
//
// Safety contract: every query that touches the group columns
// (kind/title/client_request_id/role/member_state) lives in this module or
// behind a try/catch in the caller, so a production D1 that has not applied
// migration 0023 yet keeps serving direct (1:1) chat exactly as before.
// Group routes fail closed with 503 GROUP_UNAVAILABLE in that state.
//
// Storage contract (D1 only): no new tables, no stored system messages or
// history. Invites reuse conversation_members rows (member_state='invited')
// and expire via cleanupExpiredGroupInvites; join/leave notices are derived
// by the client from member metadata and labelled as server-reported.

export const GROUP_MAX_MEMBERS = 10;
export const GROUP_INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function json(data, status = 200) {
  return Response.json(data, { status, headers: { "Cache-Control": "no-store" } });
}

function orderedPair(a, b) {
  return a < b ? [a, b] : [b, a];
}

function normalizeUserId(value) {
  if (typeof value !== "string") return null;
  const userId = value.trim().toLowerCase();
  return /^[a-z0-9_]{3,32}$/.test(userId) ? userId : null;
}

function validTitle(value) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") return undefined;
  const title = value.trim();
  // Title is plaintext metadata visible to the server; keep it short.
  return title.length >= 1 && title.length <= 64 ? title : undefined;
}

async function groupSchemaReady(env) {
  try {
    await env.DB.prepare("SELECT kind FROM conversations LIMIT 1").first();
    return true;
  } catch {
    return false;
  }
}

// A user may be invited only by someone they already have a mutual verified
// contact with, and only if they have a registered v2 device. Fingerprint
// (SAS/QR) verification stays client-side before any sending.
async function invitableUser(env, inviterId, userId) {
  const target = await env.DB.prepare("SELECT id FROM users WHERE user_id=?").bind(userId).first();
  if (!target || target.id === inviterId) return null;
  const [a, b] = orderedPair(inviterId, target.id);
  const contact = await env.DB.prepare(
    "SELECT 1 AS ok FROM verified_contact_pairs WHERE user_a_id=? AND user_b_id=?"
  ).bind(a, b).first();
  if (!contact) return { error: "CONTACT_APPROVAL_REQUIRED" };
  const device = await env.DB.prepare(
    "SELECT 1 AS ok FROM crypto_devices WHERE user_id=? AND revoked_at IS NULL LIMIT 1"
  ).bind(target.id).first();
  if (!device) return { error: "CRYPTO_V2_DEVICES_REQUIRED" };
  return { id: target.id };
}

async function groupRow(env, conversationId) {
  return env.DB.prepare(
    "SELECT id, title, created_by, created_at FROM conversations WHERE id=? AND kind='group'"
  ).bind(conversationId).first();
}

async function membership(env, conversationId, userId) {
  return env.DB.prepare(
    "SELECT role, member_state, joined_at FROM conversation_members WHERE conversation_id=? AND user_id=?"
  ).bind(conversationId, userId).first();
}

async function memberList(env, conversationId) {
  const rows = await env.DB.prepare(
    "SELECT u.id AS internalId, u.user_id AS userId, m.role, m.member_state AS state, m.joined_at AS joinedAt FROM conversation_members m JOIN users u ON u.id=m.user_id WHERE m.conversation_id=? AND m.member_state<>'left' ORDER BY m.joined_at, u.user_id"
  ).bind(conversationId).all();
  return rows.results || [];
}

async function activeCount(env, conversationId) {
  const row = await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM conversation_members WHERE conversation_id=? AND member_state IN ('active','invited')"
  ).bind(conversationId).first();
  return Number(row?.count || 0);
}

async function createGroup(request, env, session, now, readJson) {
  let body;
  try { body = await readJson(request); } catch (error) { return json({ error: error.message }, 400); }
  const title = validTitle(body?.title);
  if (title === undefined) return json({ error: "INVALID_GROUP_TITLE" }, 400);
  const clientRequestId = typeof body?.clientRequestId === "string" &&
    /^[A-Za-z0-9-]{8,64}$/.test(body.clientRequestId) ? body.clientRequestId : null;
  if (!Array.isArray(body?.memberUserIds)) return json({ error: "INVALID_GROUP_MEMBERS" }, 400);
  const memberUserIds = [...new Set(body.memberUserIds.map(normalizeUserId))];
  if (memberUserIds.includes(null) || memberUserIds.length < 2 ||
      memberUserIds.length + 1 > GROUP_MAX_MEMBERS) {
    return json({ error: "INVALID_GROUP_MEMBERS" }, 400);
  }
  if (clientRequestId) {
    const existing = await env.DB.prepare(
      "SELECT id FROM conversations WHERE created_by=? AND client_request_id=? AND kind='group'"
    ).bind(session.id, clientRequestId).first();
    if (existing) return json({ conversationId: existing.id, existing: true });
  }
  const invitees = [];
  for (const userId of memberUserIds) {
    const target = await invitableUser(env, session.id, userId);
    if (!target) return json({ error: "USER_NOT_FOUND", userId }, 404);
    if (target.error) return json({ error: target.error, userId }, 409);
    invitees.push(target.id);
  }
  const id = crypto.randomUUID();
  const statements = [
    env.DB.prepare(
      "INSERT INTO conversations (id, created_by, created_at, expires_in_seconds, kind, title, client_request_id) VALUES (?, ?, ?, 3600, 'group', ?, ?)"
    ).bind(id, session.id, now, title, clientRequestId),
    env.DB.prepare(
      "INSERT INTO conversation_members (conversation_id, user_id, joined_at, role, member_state) VALUES (?, ?, ?, 'owner', 'active')"
    ).bind(id, session.id, now),
    // Invitees are NOT active and NOT key-distribution targets until they accept.
    ...invitees.map((userId) => env.DB.prepare(
      "INSERT INTO conversation_members (conversation_id, user_id, joined_at, role, member_state) VALUES (?, ?, ?, 'member', 'invited')"
    ).bind(id, userId, now)),
    // Groups are v2 from creation; there is no approval flow and no v1 path.
    env.DB.prepare(
      "INSERT INTO conversation_crypto_modes (conversation_id, protocol_version, enabled_by_user_id, enabled_at) VALUES (?, 2, ?, ?)"
    ).bind(id, session.id, now)
  ];
  try {
    await env.DB.batch(statements);
  } catch (error) {
    // Idempotency race: a concurrent retry with the same clientRequestId won.
    if (clientRequestId) {
      const existing = await env.DB.prepare(
        "SELECT id FROM conversations WHERE created_by=? AND client_request_id=? AND kind='group'"
      ).bind(session.id, clientRequestId).first();
      if (existing) return json({ conversationId: existing.id, existing: true });
    }
    throw error;
  }
  return json({ conversationId: id, existing: false }, 201);
}

async function inviteMember(request, env, session, conversationId, now, readJson) {
  const group = await groupRow(env, conversationId);
  const mine = group && await membership(env, conversationId, session.id);
  if (!group || !mine || mine.member_state !== "active") return json({ error: "CONVERSATION_NOT_FOUND" }, 404);
  if (mine.role !== "owner") return json({ error: "GROUP_OWNER_REQUIRED" }, 403);
  let body;
  try { body = await readJson(request); } catch (error) { return json({ error: error.message }, 400); }
  const userId = normalizeUserId(body?.userId);
  if (!userId) return json({ error: "INVALID_USER_ID" }, 400);
  if (await activeCount(env, conversationId) >= GROUP_MAX_MEMBERS) {
    return json({ error: "GROUP_FULL" }, 409);
  }
  const target = await invitableUser(env, session.id, userId);
  if (!target) return json({ error: "USER_NOT_FOUND", userId }, 404);
  if (target.error) return json({ error: target.error, userId }, 409);
  const existing = await membership(env, conversationId, target.id);
  if (existing && existing.member_state !== "left") return json({ error: "ALREADY_MEMBER" }, 409);
  if (existing) {
    await env.DB.prepare(
      "UPDATE conversation_members SET member_state='invited', role='member', joined_at=? WHERE conversation_id=? AND user_id=?"
    ).bind(now, conversationId, target.id).run();
  } else {
    await env.DB.prepare(
      "INSERT INTO conversation_members (conversation_id, user_id, joined_at, role, member_state) VALUES (?, ?, ?, 'member', 'invited')"
    ).bind(conversationId, target.id, now).run();
  }
  return json({ invited: userId }, 201);
}

async function respondToInvite(env, session, conversationId, now, accept) {
  const group = await groupRow(env, conversationId);
  const mine = group && await membership(env, conversationId, session.id);
  if (!group || !mine || mine.member_state !== "invited") return json({ error: "INVITE_NOT_FOUND" }, 404);
  if (now - Number(mine.joined_at) > GROUP_INVITE_TTL_MS) {
    await env.DB.prepare(
      "UPDATE conversation_members SET member_state='left' WHERE conversation_id=? AND user_id=?"
    ).bind(conversationId, session.id).run();
    return json({ error: "INVITE_EXPIRED" }, 410);
  }
  await env.DB.prepare(
    "UPDATE conversation_members SET member_state=?, joined_at=? WHERE conversation_id=? AND user_id=? AND member_state='invited'"
  ).bind(accept ? "active" : "left", now, conversationId, session.id).run();
  return json({ accepted: accept });
}

async function removeMember(env, session, conversationId, targetUserId, now) {
  const group = await groupRow(env, conversationId);
  const mine = group && await membership(env, conversationId, session.id);
  if (!group || !mine || mine.member_state === "left") return json({ error: "CONVERSATION_NOT_FOUND" }, 404);
  const target = await env.DB.prepare("SELECT id FROM users WHERE user_id=?").bind(targetUserId).first();
  if (!target) return json({ error: "USER_NOT_FOUND" }, 404);
  const theirs = await membership(env, conversationId, target.id);
  if (!theirs || theirs.member_state === "left") return json({ error: "MEMBER_NOT_FOUND" }, 404);
  const self = target.id === session.id;
  if (!self && mine.role !== "owner") return json({ error: "GROUP_OWNER_REQUIRED" }, 403);
  if (!self && theirs.role === "owner") return json({ error: "GROUP_OWNER_CANNOT_BE_REMOVED" }, 409);
  const statements = [
    env.DB.prepare(
      "UPDATE conversation_members SET member_state='left', role='member' WHERE conversation_id=? AND user_id=?"
    ).bind(conversationId, target.id)
  ];
  if (self && theirs.role === "owner") {
    // Transfer ownership to the longest-standing active member, if any.
    statements.push(env.DB.prepare(
      "UPDATE conversation_members SET role='owner' WHERE conversation_id=? AND user_id=(SELECT user_id FROM conversation_members WHERE conversation_id=? AND member_state='active' AND user_id<>? ORDER BY joined_at, user_id LIMIT 1)"
    ).bind(conversationId, conversationId, target.id));
  }
  await env.DB.batch(statements);
  const remaining = await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM conversation_members WHERE conversation_id=? AND member_state='active'"
  ).bind(conversationId).first();
  if (Number(remaining?.count || 0) === 0) {
    await env.DB.prepare("DELETE FROM conversations WHERE id=? AND kind='group'").bind(conversationId).run();
  }
  return json({ removed: targetUserId, leftAt: now });
}

async function renameGroup(request, env, session, conversationId, readJson) {
  const group = await groupRow(env, conversationId);
  const mine = group && await membership(env, conversationId, session.id);
  if (!group || !mine || mine.member_state !== "active") return json({ error: "CONVERSATION_NOT_FOUND" }, 404);
  if (mine.role !== "owner") return json({ error: "GROUP_OWNER_REQUIRED" }, 403);
  let body;
  try { body = await readJson(request); } catch (error) { return json({ error: error.message }, 400); }
  const title = validTitle(body?.title);
  if (title === undefined) return json({ error: "INVALID_GROUP_TITLE" }, 400);
  await env.DB.prepare("UPDATE conversations SET title=? WHERE id=? AND kind='group'")
    .bind(title, conversationId).run();
  return json({ title });
}

// Group rows for GET /api/conversations. Throws if migration 0023 is absent;
// the caller catches and returns direct conversations only.
export async function listGroupConversations(env, userId, now) {
  const rows = await env.DB.prepare(
    "SELECT c.id, c.title, c.created_at, mine.member_state AS my_state, mine.role AS my_role, (SELECT COUNT(*) FROM conversation_members m WHERE m.conversation_id=c.id AND m.member_state='active') AS member_count, (SELECT COUNT(*) FROM encrypted_messages em LEFT JOIN conversation_reads cr ON cr.conversation_id=em.conversation_id AND cr.user_id=? WHERE em.conversation_id=c.id AND em.sender_user_id<>? AND em.expires_at>? AND (cr.last_read_at IS NULL OR em.created_at>cr.last_read_at OR (em.created_at=cr.last_read_at AND em.id>COALESCE(cr.last_read_message_id,'')))) AS unread_count FROM conversations c JOIN conversation_members mine ON mine.conversation_id=c.id AND mine.user_id=? WHERE c.kind='group' AND mine.member_state IN ('active','invited') ORDER BY c.created_at DESC"
  ).bind(userId, userId, now, userId).all();
  return (rows.results || []).map((row) => ({
    id: row.id,
    kind: "group",
    title: row.title,
    created_at: row.created_at,
    my_state: row.my_state,
    my_role: row.my_role,
    member_count: Number(row.member_count || 0),
    unread_count: row.my_state === "active" ? Number(row.unread_count || 0) : 0
  }));
}

// Returns "group" | "direct" | null (unknown conversation). Throws when the
// group columns do not exist yet; callers treat that as legacy direct chat.
export async function conversationKind(env, conversationId) {
  const row = await env.DB.prepare("SELECT kind FROM conversations WHERE id=?")
    .bind(conversationId).first();
  return row ? row.kind : null;
}

export async function cleanupExpiredGroupInvites(env, now) {
  try {
    await env.DB.prepare(
      "UPDATE conversation_members SET member_state='left' WHERE member_state='invited' AND joined_at<?"
    ).bind(now - GROUP_INVITE_TTL_MS).run();
  } catch {
    // Migration 0023 not applied yet; nothing to clean up.
  }
}

export async function handleGroupApi(request, env, session, { url, now = Date.now(), readJson, checkRateLimit }) {
  const path = url.pathname;
  const method = request.method;
  const isGroupRoute = path === "/api/conversations/group" ||
    /^\/api\/conversations\/[a-f0-9-]{36}\/(members|accept|decline|title)(\/[a-z0-9_]{3,32})?$/i.test(path);
  if (!isGroupRoute) return null;
  if (!await groupSchemaReady(env)) {
    return json({ error: "GROUP_UNAVAILABLE", message: "グループ機能の準備が完了していません。" }, 503);
  }
  if (path === "/api/conversations/group" && method === "POST") {
    if (checkRateLimit && !await checkRateLimit(env, request, "group-create", 10, session.id)) {
      return json({ error: "RATE_LIMITED" }, 429);
    }
    return createGroup(request, env, session, now, readJson);
  }
  const match = path.match(/^\/api\/conversations\/([a-f0-9-]{36})\/(members|accept|decline|title)(?:\/([a-z0-9_]{3,32}))?$/i);
  if (!match) return json({ error: "NOT_FOUND" }, 404);
  const [, conversationId, sub, targetUserId] = match;
  if (sub === "members" && method === "GET" && !targetUserId) {
    const group = await groupRow(env, conversationId);
    const mine = group && await membership(env, conversationId, session.id);
    if (!group || !mine || mine.member_state === "left") return json({ error: "CONVERSATION_NOT_FOUND" }, 404);
    return json({
      id: group.id, kind: "group", title: group.title,
      myState: mine.member_state, myRole: mine.role,
      members: await memberList(env, conversationId)
    });
  }
  if (sub === "members" && method === "POST" && !targetUserId) {
    if (checkRateLimit && !await checkRateLimit(env, request, "group-invite", 30, conversationId)) {
      return json({ error: "RATE_LIMITED" }, 429);
    }
    return inviteMember(request, env, session, conversationId, now, readJson);
  }
  if (sub === "members" && method === "DELETE" && targetUserId) {
    return removeMember(env, session, conversationId, targetUserId.toLowerCase(), now);
  }
  if (sub === "accept" && method === "POST") return respondToInvite(env, session, conversationId, now, true);
  if (sub === "decline" && method === "POST") return respondToInvite(env, session, conversationId, now, false);
  if (sub === "title" && method === "PATCH") return renameGroup(request, env, session, conversationId, readJson);
  return json({ error: "NOT_FOUND" }, 404);
}
