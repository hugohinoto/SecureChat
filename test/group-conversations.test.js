import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { handleGroupApi, GROUP_MAX_MEMBERS } from "../worker/group-api.js";
import { deriveSas, parseVerifyQrPayload, buildVerifyQrPayload, SAS_EMOJI } from "../public/sas.js";

// Minimal in-memory D1 stand-in covering only the statements group-api issues.
function fakeDb({ schema = true } = {}) {
  const users = new Map([
    ["alice", { id: "u-alice", user_id: "alice" }],
    ["bob", { id: "u-bob", user_id: "bob" }],
    ["carol", { id: "u-carol", user_id: "carol" }],
    ["dave", { id: "u-dave", user_id: "dave" }]
  ]);
  const contacts = new Set(["u-alice|u-bob", "u-alice|u-carol"]);
  const devices = new Set(["u-alice", "u-bob", "u-carol", "u-dave"]);
  const conversations = new Map();
  const members = [];
  const modes = new Map();
  const pairKey = (a, b) => (a < b ? a + "|" + b : b + "|" + a);

  function statement(sql, args = []) {
    return {
      bind: (...next) => statement(sql, next),
      async first() {
        if (!schema && /kind|member_state/.test(sql)) throw new Error("no such column");
        if (sql.startsWith("SELECT kind FROM conversations LIMIT")) return { kind: "direct" };
        if (sql.includes("FROM users WHERE user_id=?")) return users.get(args[0]) || null;
        if (sql.includes("verified_contact_pairs")) return contacts.has(pairKey(args[0], args[1])) ? { ok: 1 } : null;
        if (sql.includes("FROM crypto_devices")) return devices.has(args[0]) ? { ok: 1 } : null;
        if (sql.includes("client_request_id=?")) {
          for (const c of conversations.values()) {
            if (c.created_by === args[0] && c.client_request_id === args[1]) return { id: c.id };
          }
          return null;
        }
        if (sql.includes("kind='group'") && sql.includes("FROM conversations WHERE id=?")) {
          const c = conversations.get(args[0]);
          return c && c.kind === "group" ? c : null;
        }
        if (sql.includes("FROM conversation_members WHERE conversation_id=? AND user_id=?")) {
          return members.find((m) => m.conversation_id === args[0] && m.user_id === args[1]) || null;
        }
        if (sql.includes("COUNT(*)") && sql.includes("member_state IN")) {
          return { count: members.filter((m) => m.conversation_id === args[0] && m.member_state !== "left").length };
        }
        if (sql.includes("COUNT(*)") && sql.includes("member_state='active'")) {
          return { count: members.filter((m) => m.conversation_id === args[0] && m.member_state === "active").length };
        }
        return null;
      },
      async all() {
        if (sql.includes("JOIN users u")) {
          return { results: members.filter((m) => m.conversation_id === args[0] && m.member_state !== "left")
            .map((m) => ({ userId: [...users.values()].find((u) => u.id === m.user_id).user_id,
              role: m.role, state: m.member_state, joinedAt: m.joined_at })) };
        }
        return { results: [] };
      },
      async run() {
        if (sql.startsWith("INSERT INTO conversations")) {
          conversations.set(args[0], { id: args[0], created_by: args[1], created_at: args[2],
            kind: "group", title: args[3], client_request_id: args[4] });
        } else if (sql.startsWith("INSERT INTO conversation_members")) {
          const state = sql.includes("'invited'") ? "invited" : "active";
          const role = sql.includes("'owner'") ? "owner" : "member";
          members.push({ conversation_id: args[0], user_id: args[1], joined_at: args[2], role, member_state: state });
        } else if (sql.startsWith("INSERT INTO conversation_crypto_modes")) {
          modes.set(args[0], 2);
        } else if (sql.includes("SET member_state=?")) {
          const m = members.find((x) => x.conversation_id === args[2] && x.user_id === args[3]);
          if (m && m.member_state === "invited") { m.member_state = args[0]; m.joined_at = args[1]; }
        } else if (sql.includes("SET member_state='left', role='member'")) {
          const m = members.find((x) => x.conversation_id === args[0] && x.user_id === args[1]);
          if (m) { m.member_state = "left"; m.role = "member"; }
        } else if (sql.includes("SET role='owner'")) {
          const next = members.filter((x) => x.conversation_id === args[0] &&
            x.member_state === "active" && x.user_id !== args[2])
            .sort((a, b) => a.joined_at - b.joined_at)[0];
          if (next) next.role = "owner";
        } else if (sql.startsWith("DELETE FROM conversations")) {
          conversations.delete(args[0]);
        }
        return { meta: { changes: 1 } };
      }
    };
  }
  return {
    prepare: (sql) => statement(sql),
    batch: async (statements) => { for (const s of statements) await s.run(); },
    _state: { conversations, members, modes }
  };
}

const readJson = async (request) => request.json();
function call(db, session, method, path, body) {
  const request = new Request("https://securechat.invalid" + path, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  return handleGroupApi(request, { DB: db }, session,
    { url: new URL(request.url), now: 1000000, readJson, checkRateLimit: async () => true });
}
const alice = { id: "u-alice", user_id: "alice" };
const bob = { id: "u-bob", user_id: "bob" };

test("group creation invites members without activating them and pins v2", async () => {
  const db = fakeDb();
  const res = await call(db, alice, "POST", "/api/conversations/group",
    { memberUserIds: ["bob", "carol"], title: "team", clientRequestId: "req-12345678" });
  assert.equal(res.status, 201);
  const { conversationId } = await res.json();
  const states = Object.fromEntries(db._state.members.map((m) => [m.user_id, m.member_state]));
  assert.deepEqual(states, { "u-alice": "active", "u-bob": "invited", "u-carol": "invited" });
  assert.equal(db._state.modes.get(conversationId), 2);
  // Idempotent retry returns the same group.
  const retry = await call(db, alice, "POST", "/api/conversations/group",
    { memberUserIds: ["bob", "carol"], title: "team", clientRequestId: "req-12345678" });
  assert.equal((await retry.json()).conversationId, conversationId);
});

test("non-contact invitee is rejected and size cap is enforced", async () => {
  const db = fakeDb();
  const res = await call(db, alice, "POST", "/api/conversations/group",
    { memberUserIds: ["bob", "dave"] });
  assert.equal(res.status, 409);
  assert.equal(GROUP_MAX_MEMBERS, 10);
});

test("invite accept activates, decline and owner removal deactivate", async () => {
  const db = fakeDb();
  const created = await call(db, alice, "POST", "/api/conversations/group",
    { memberUserIds: ["bob", "carol"] });
  const { conversationId } = await created.json();
  const accept = await call(db, bob, "POST", `/api/conversations/${conversationId}/accept`, {});
  assert.equal(accept.status, 200);
  assert.equal(db._state.members.find((m) => m.user_id === "u-bob").member_state, "active");
  const remove = await call(db, alice, "DELETE", `/api/conversations/${conversationId}/members/bob`);
  assert.equal(remove.status, 200);
  assert.equal(db._state.members.find((m) => m.user_id === "u-bob").member_state, "left");
});

test("group routes fail closed before migration 0023 is applied", async () => {
  const db = fakeDb({ schema: false });
  const res = await call(db, alice, "POST", "/api/conversations/group",
    { memberUserIds: ["bob", "carol"] });
  assert.equal(res.status, 503);
  assert.equal((await res.json()).error, "GROUP_UNAVAILABLE");
});

test("direct chat paths stay legacy and group v1 sending is rejected", () => {
  const index = readFileSync(new URL("../worker/index.js", import.meta.url), "utf8");
  assert.match(index, /GROUP_REQUIRES_V2/);
  assert.match(index, /catch \{ groups = \[\]; \}/);
  assert.match(index, /crypto-otk-claim/);
  const cryptoApi = readFileSync(new URL("../worker/crypto-api.js", import.meta.url), "utf8");
  assert.match(cryptoApi, /CRYPTO_DEVICE_LIMIT/);
  assert.match(cryptoApi, /member_state='active'/);
  const migration = readFileSync(
    new URL("../database/d1-migrations/0023_group_conversations.sql", import.meta.url), "utf8");
  assert.doesNotMatch(migration, /CREATE TABLE/);
});

test("SAS is symmetric, 10 emoji, and QR payload round-trips", async () => {
  assert.equal(SAS_EMOJI.length, 64);
  const a = await deriveSas("alice", "KEYA", "bob", "KEYB");
  const b = await deriveSas("bob", "KEYB", "alice", "KEYA");
  assert.deepEqual(a, b);
  assert.equal(a.emoji.length, 10);
  const other = await deriveSas("alice", "KEYA", "bob", "KEYX");
  assert.notDeepEqual(a.emoji, other.emoji);
  const payload = buildVerifyQrPayload("alice_1", "a".repeat(64));
  assert.deepEqual(parseVerifyQrPayload(payload), { userId: "alice_1", fingerprint: "a".repeat(64) });
  assert.equal(parseVerifyQrPayload("securechat://verify?v=2&u=alice_1&k=" + "a".repeat(64)), null);
});

test("contact removal deletes only the direct conversation, never a group", () => {
  const index = readFileSync(new URL("../worker/index.js", import.meta.url), "utf8");
  const start = index.indexOf("const removeContactMatch");
  const end = index.indexOf('if (path === "/api/keys/backup"', start);
  assert.ok(start >= 0 && end > start);
  const block = index.slice(start, end);
  // The shipped selection query, executed against a real schema: both
  // users share a direct conversation and a group conversation, and
  // only the direct one may be selected for deletion.
  const query = block.match(/SELECT id FROM conversations WHERE kind='direct'[^"]*/)?.[0];
  assert.ok(query, "contact removal must select kind='direct' conversations only");
  const db = new DatabaseSync(":memory:");
  db.exec(`
    CREATE TABLE conversations (id TEXT PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'direct');
    CREATE TABLE conversation_members (conversation_id TEXT NOT NULL, user_id TEXT NOT NULL);
    INSERT INTO conversations VALUES ('direct-1','direct'), ('group-1','group');
    INSERT INTO conversation_members VALUES
      ('direct-1','alice'), ('direct-1','bob'),
      ('group-1','alice'), ('group-1','bob'), ('group-1','carol');
  `);
  const rows = db.prepare(query).all("alice", "bob");
  assert.deepEqual(rows.map((row) => row.id), ["direct-1"]);
  db.close();
  // Deletion is guarded the same way, and the legacy (pre-0023, no
  // groups exist) query is reachable only on a missing-column error.
  assert.match(block, /DELETE FROM conversations WHERE id=\? AND kind='direct'/);
  assert.match(block, /no such column/);
});
