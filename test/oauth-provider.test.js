import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { handleOauthAdmin, handleOauthApi, pairwiseSubject } from "../worker/oauth-api.js";

const encoder = new TextEncoder();
async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function b64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fakeDb({ schema = true } = {}) {
  const clients = new Map(), codes = new Map(), tokens = new Map(), consents = new Map();
  const users = new Map([["u-alice", { id: "u-alice", user_id: "alice", avatar_key: "blue" }]]);
  function statement(sql, args = []) {
    return {
      bind: (...next) => statement(sql, next),
      async first() {
        if (!schema && sql.includes("oauth_")) throw new Error("no such table: oauth_clients");
        if (sql.includes("FROM oauth_clients WHERE client_id=?")) return clients.get(args[0]) || null;
        if (sql.includes("FROM oauth_consents WHERE user_id=?")) return consents.get(args[0] + "|" + args[1]) || null;
        if (sql.includes("FROM oauth_codes WHERE code_hash=?")) return codes.get(args[0]) || null;
        if (sql.includes("FROM oauth_tokens t JOIN users")) {
          const t = tokens.get(args[0]);
          if (!t || t.kind !== "access" || t.revoked_at || t.expires_at <= args[1]) return null;
          const u = users.get(t.user_id);
          return { client_id: t.client_id, user_id: t.user_id, scope: t.scope, login_id: u.user_id, avatar_key: u.avatar_key };
        }
        if (sql.includes("FROM oauth_tokens WHERE token_hash=? AND kind='refresh'")) {
          const t = tokens.get(args[0]); return t && t.kind === "refresh" ? t : null;
        }
        if (sql.includes("SELECT kind, family_id FROM oauth_tokens")) {
          const t = tokens.get(args[0]);
          return t && t.client_id === args[1] ? { kind: t.kind, family_id: t.family_id } : null;
        }
        return null;
      },
      async all() {
        if (!schema && sql.includes("oauth_")) throw new Error("no such table: oauth_clients");
        if (sql.includes("FROM oauth_consents o JOIN oauth_clients")) {
          return { results: [...consents.values()].filter((c) => c.user_id === args[0])
            .map((c) => ({ client_id: c.client_id, name: clients.get(c.client_id).name, scope: c.scope, granted_at: c.granted_at })) };
        }
        if (sql.includes("FROM oauth_clients ORDER BY")) return { results: [...clients.values()] };
        return { results: [] };
      },
      async run() {
        if (!schema && sql.includes("oauth_")) throw new Error("no such table: oauth_clients");
        let changes = 1;
        if (sql.startsWith("INSERT INTO oauth_clients")) {
          clients.set(args[0], { client_id: args[0], secret_hash: args[1], name: args[2],
            redirect_uris_json: args[3], allowed_scopes: args[4], status: "active", created_at: args[6] });
        } else if (sql.startsWith("INSERT INTO oauth_consents")) {
          consents.set(args[0] + "|" + args[1], { user_id: args[0], client_id: args[1], scope: args[2], granted_at: args[3] });
        } else if (sql.startsWith("INSERT INTO oauth_codes")) {
          codes.set(args[0], { code_hash: args[0], client_id: args[1], user_id: args[2], redirect_uri: args[3],
            scope: args[4], nonce: args[5], code_challenge: args[6], expires_at: args[7], used_at: null });
        } else if (sql.startsWith("INSERT INTO oauth_tokens")) {
          const kind = sql.includes("'access'") ? "access" : "refresh";
          tokens.set(args[0], { token_hash: args[0], kind, client_id: args[1], user_id: args[2],
            scope: args[3], family_id: args[4], expires_at: args[5], revoked_at: null, created_at: args[6] });
        } else if (sql.startsWith("UPDATE oauth_codes SET used_at")) {
          const c = codes.get(args[1]);
          // Consent-transaction consume additionally binds client/user/
          // redirect/scope/nonce/challenge (args[3..8]) when present.
          const bound = args.length < 9 || (c && c.client_id === args[3] && c.user_id === args[4] &&
            c.redirect_uri === args[5] && c.scope === args[6] && c.nonce === args[7] &&
            c.code_challenge === args[8]);
          if (c && bound && !c.used_at && c.expires_at > args[2]) c.used_at = args[0]; else changes = 0;
        } else if (sql.includes("UPDATE oauth_tokens SET revoked_at=? WHERE family_id=?")) {
          for (const t of tokens.values()) if (t.family_id === args[1] && !t.revoked_at) t.revoked_at = args[0];
        } else if (sql.includes("UPDATE oauth_tokens SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL")) {
          const t = tokens.get(args[1]);
          if (t && !t.revoked_at) t.revoked_at = args[0]; else changes = 0;
        } else if (sql.includes("UPDATE oauth_tokens SET revoked_at=? WHERE token_hash=?")) {
          const t = tokens.get(args[1]); if (t) t.revoked_at = args[0];
        } else if (sql.includes("UPDATE oauth_tokens SET revoked_at=? WHERE user_id=?")) {
          for (const t of tokens.values()) if (t.user_id === args[1] && t.client_id === args[2] && !t.revoked_at) t.revoked_at = args[0];
        } else if (sql.includes("UPDATE oauth_tokens SET revoked_at=? WHERE client_id=?")) {
          for (const t of tokens.values()) if (t.client_id === args[1] && !t.revoked_at) t.revoked_at = args[0];
        } else if (sql.startsWith("DELETE FROM oauth_consents")) {
          consents.delete(args[0] + "|" + args[1]);
        } else if (sql.startsWith("UPDATE oauth_clients SET secret_hash=? WHERE client_id=? AND status='active'")) {
          const c = clients.get(args[1]);
          if (c && c.status === "active" && c.secret_hash) c.secret_hash = args[0]; else changes = 0;
        } else if (sql.startsWith("UPDATE oauth_clients SET secret_hash=? WHERE client_id=? AND secret_hash=?")) {
          const c = clients.get(args[1]);
          if (c && c.secret_hash === args[2]) c.secret_hash = args[0]; else changes = 0;
        } else if (sql.startsWith("UPDATE oauth_clients SET status='disabled'")) {
          const c = clients.get(args[0]); if (c) c.status = "disabled";
        } else if (sql.startsWith("DELETE FROM oauth_clients WHERE client_id=?")) {
          clients.delete(args[0]);
        } else if (sql.startsWith("DELETE FROM oauth_codes WHERE client_id=?")) {
          for (const [k, c] of codes) if (c.client_id === args[0]) codes.delete(k);
        }
        return { meta: { changes } };
      }
    };
  }
  return { prepare: (sql) => statement(sql),
    batch: async (statements) => { for (const s of statements) await s.run(); },
    _clients: clients, _tokens: tokens };
}

async function makeEnv({ schema = true, configured = true } = {}) {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const env = { DB: fakeDb({ schema }) };
  if (configured) {
    env.SECURECHAT_OIDC_SIGNING_KEY_JWK = JSON.stringify({ ...jwk, kid: "test-key-1" });
    env.SECURECHAT_OIDC_SUBJECT_SECRET = "test-subject-secret-at-least-32-chars-long";
  }
  return env;
}
function deps(url, session = { id: "u-alice", user_id: "alice", is_admin: 1, created_at: Date.now() }) {
  return { url, session, getSession: async () => session,
    readCookie: () => session?.token || "session-token",
    sameOrigin: () => true, checkRateLimit: async () => true,
    readJson: async (request) => JSON.parse(await request.text()) };
}
async function call(env, path, { method = "GET", body, headers = {}, session } = {}) {
  const url = new URL("https://securechat.example" + path);
  const request = new Request(url, { method, headers, body });
  return handleOauthApi(request, env, deps(url, session));
}
async function registerClient(env, name = "Partner Service") {
  const url = new URL("https://securechat.example/api/admin/oauth-clients");
  const request = new Request(url, { method: "POST",
    body: JSON.stringify({ name, redirectUris: ["https://partner.example/callback"] }) });
  const res = await handleOauthAdmin(request, env, deps(url));
  assert.equal(res.status, 201);
  return res.json();
}
const VERIFIER = "test-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
async function challenge() {
  return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(VERIFIER))));
}
async function authorize(env, client, extra = {}) {
  const params = new URLSearchParams({ response_type: "code", client_id: client.clientId,
    redirect_uri: "https://partner.example/callback", scope: "openid profile",
    state: "xyz", nonce: "n-1", code_challenge: await challenge(), code_challenge_method: "S256", ...extra });
  return call(env, "/oauth/authorize?" + params);
}
async function consentTransactionFrom(page) {
  assert.equal(page.status, 200);
  const html = await page.text();
  const match = html.match(/name="consent_transaction" value="([^"]+)"/);
  assert.ok(match, "consent page must carry a consent transaction");
  return match[1];
}
async function approveParams(client, extra = {}) {
  return new URLSearchParams({ response_type: "code", client_id: client.clientId,
    redirect_uri: "https://partner.example/callback", scope: "openid profile",
    state: "xyz", nonce: "n-1", code_challenge: await challenge(), code_challenge_method: "S256",
    decision: "approve", ...extra });
}
async function postAuthorize(env, params, session) {
  return call(env, "/oauth/authorize", { method: "POST", body: params.toString(), session,
    headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: "https://securechat.example" } });
}
async function approveAndGetCode(env, client) {
  const consentTransaction = await consentTransactionFrom(await authorize(env, client));
  const params = await approveParams(client, { consent_transaction: consentTransaction });
  const res = await call(env, "/oauth/authorize", { method: "POST", body: params.toString(),
    headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: "https://securechat.example" } });
  assert.equal(res.status, 302);
  const location = new URL(res.headers.get("Location"));
  assert.equal(location.searchParams.get("state"), "xyz");
  return location.searchParams.get("code");
}
async function tokenRequest(env, client, form) {
  return call(env, "/oauth/token", { method: "POST",
    body: new URLSearchParams({ client_id: client.clientId, client_secret: client.clientSecret, ...form }).toString(),
    headers: { "Content-Type": "application/x-www-form-urlencoded" } });
}

test("unconfigured OIDC fails closed with 503", async () => {
  const env = await makeEnv({ configured: false });
  const res = await call(env, "/.well-known/openid-configuration");
  assert.equal(res.status, 503);
  assert.equal((await res.json()).error, "temporarily_unavailable");
});

test("migration not applied closes OIDC with 503", async () => {
  const env = await makeEnv({ schema: false });
  const client = { clientId: "sc_testclient123456" };
  const res = await authorize(env, client);
  assert.equal(res.status, 503);
});

test("discovery and JWKS expose only public material", async () => {
  const env = await makeEnv();
  const discovery = await (await call(env, "/.well-known/openid-configuration")).json();
  assert.equal(discovery.issuer, "https://securechat.example");
  assert.deepEqual(discovery.code_challenge_methods_supported, ["S256"]);
  const jwks = await (await call(env, "/oauth/jwks.json")).json();
  assert.equal(jwks.keys.length, 1);
  assert.equal(jwks.keys[0].kid, "test-key-1");
  assert.equal(jwks.keys[0].d, undefined);
});

test("full flow: consent, code, PKCE token, userinfo, refresh rotation and reuse detection", async () => {
  const env = await makeEnv();
  const client = await registerClient(env);
  assert.ok(client.clientSecret);
  const stored = env.DB._clients.get(client.clientId);
  assert.notEqual(stored.secret_hash, client.clientSecret);

  const code = await approveAndGetCode(env, client);
  const tokenRes = await tokenRequest(env, client, { grant_type: "authorization_code", code,
    redirect_uri: "https://partner.example/callback", code_verifier: VERIFIER });
  assert.equal(tokenRes.status, 200);
  const tokens = await tokenRes.json();
  assert.ok(tokens.access_token && tokens.refresh_token && tokens.id_token);
  const payload = JSON.parse(Buffer.from(tokens.id_token.split(".")[1], "base64url").toString());
  assert.equal(payload.aud, client.clientId);
  assert.equal(payload.nonce, "n-1");
  assert.notEqual(payload.sub, "u-alice");

  // Code reuse is rejected.
  const reuse = await tokenRequest(env, client, { grant_type: "authorization_code", code,
    redirect_uri: "https://partner.example/callback", code_verifier: VERIFIER });
  assert.equal(reuse.status, 400);

  const info = await (await call(env, "/oauth/userinfo",
    { headers: { Authorization: "Bearer " + tokens.access_token } })).json();
  assert.equal(info.sub, payload.sub);
  assert.equal(info.preferred_username, "alice");

  // Refresh rotates; presenting the old token again revokes the family.
  const refreshed = await (await tokenRequest(env, client,
    { grant_type: "refresh_token", refresh_token: tokens.refresh_token })).json();
  assert.ok(refreshed.refresh_token && refreshed.refresh_token !== tokens.refresh_token);
  const reuseRefresh = await tokenRequest(env, client,
    { grant_type: "refresh_token", refresh_token: tokens.refresh_token });
  assert.equal(reuseRefresh.status, 400);
  const afterRevoke = await tokenRequest(env, client,
    { grant_type: "refresh_token", refresh_token: refreshed.refresh_token });
  assert.equal(afterRevoke.status, 400);
});

test("PKCE mismatch and redirect mismatch are rejected", async () => {
  const env = await makeEnv();
  const client = await registerClient(env);
  const code = await approveAndGetCode(env, client);
  const bad = await tokenRequest(env, client, { grant_type: "authorization_code", code,
    redirect_uri: "https://partner.example/callback",
    code_verifier: "wrong-verifier-0123456789-abcdefghijklmnopqrstuvwxyz" });
  assert.equal(bad.status, 400);
  assert.equal((await bad.json()).error, "invalid_grant");

  const badRedirect = await authorize(env, client, { redirect_uri: "https://evil.example/callback" });
  assert.equal(badRedirect.status, 400); // fatal page, never redirects to unregistered URI
  assert.equal(badRedirect.headers.get("Location"), null);
});

test("subject is pairwise per client and stable", async () => {
  const env = await makeEnv();
  const a1 = await pairwiseSubject(env, "client-a", "u-alice");
  const a2 = await pairwiseSubject(env, "client-a", "u-alice");
  const b = await pairwiseSubject(env, "client-b", "u-alice");
  assert.equal(a1, a2);
  assert.notEqual(a1, b);
});

test("connections list and disconnect revoke tokens", async () => {
  const env = await makeEnv();
  const client = await registerClient(env);
  const code = await approveAndGetCode(env, client);
  const tokens = await (await tokenRequest(env, client, { grant_type: "authorization_code", code,
    redirect_uri: "https://partner.example/callback", code_verifier: VERIFIER })).json();
  const list = await (await call(env, "/api/oauth/connections")).json();
  assert.equal(list.connections.length, 1);
  const del = await call(env, "/api/oauth/connections/" + client.clientId, { method: "DELETE" });
  assert.equal(del.status, 200);
  const info = await call(env, "/oauth/userinfo",
    { headers: { Authorization: "Bearer " + tokens.access_token } });
  assert.equal(info.status, 401);
});

test("linked services are visible only to admins", async () => {
  const env = await makeEnv();
  const client = await registerClient(env);
  const nonAdmin = { id: "u-alice", user_id: "alice", is_admin: 0, created_at: Date.now() };
  const list = await call(env, "/api/oauth/connections", { session: nonAdmin });
  assert.equal(list.status, 403);
  assert.equal((await list.json()).error, "ADMIN_REQUIRED");
  const del = await call(env, "/api/oauth/connections/" + client.clientId,
    { method: "DELETE", session: nonAdmin });
  assert.equal(del.status, 403);
  // UI: the button starts hidden and is only revealed for admins.
  const html = readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
  assert.match(html, /id="oauth-connections-button" type="button" hidden/);
  const app = readFileSync(new URL("../public/app.js", import.meta.url), "utf8");
  assert.match(app, /oauthConnectionsButton\.hidden=!user\.isAdmin/);
});

test("migration is additive and index wiring keeps chat routes isolated", () => {
  const migration = readFileSync(new URL("../database/d1-migrations/0024_oauth_provider.sql", import.meta.url), "utf8");
  assert.match(migration, /CREATE TABLE IF NOT EXISTS oauth_clients/);
  assert.doesNotMatch(migration, /DROP|ALTER TABLE (users|conversations|sessions)/);
  const index = readFileSync(new URL("../worker/index.js", import.meta.url), "utf8");
  assert.match(index, /handleOauthApi\(request, env/);
  assert.match(index, /cleanupExpiredOauth\(env, now\)/);
});

test("consent POST without a consent transaction is rejected (M-12)", async () => {
  const env = await makeEnv();
  const client = await registerClient(env);
  const res = await postAuthorize(env, await approveParams(client));
  assert.equal(res.status, 403);
  assert.equal(res.headers.get("Location"), null);
  // No consent was recorded: a fresh authorize still shows the consent page.
  assert.equal((await authorize(env, client)).status, 200);
});

test("consent transaction binds scope/state/session and is single-use (M-12)", async () => {
  const env = await makeEnv();
  const client = await registerClient(env);
  const txn = await consentTransactionFrom(await authorize(env, client));

  // Tampered scope does not match what was displayed.
  const tamperedScope = await postAuthorize(env,
    await approveParams(client, { consent_transaction: txn, scope: "openid" }));
  assert.equal(tamperedScope.status, 403);
  // Tampered state breaks the transaction signature.
  const tamperedState = await postAuthorize(env,
    await approveParams(client, { consent_transaction: txn, state: "attacker" }));
  assert.equal(tamperedState.status, 403);
  // A different session of the same user cannot spend the transaction.
  const otherSession = await postAuthorize(env,
    await approveParams(client, { consent_transaction: txn }),
    { id: "u-alice", user_id: "alice", is_admin: 1, created_at: Date.now(), token: "other-session-token" });
  assert.equal(otherSession.status, 403);

  // The genuine submission still works exactly once.
  const ok = await postAuthorize(env, await approveParams(client, { consent_transaction: txn }));
  assert.equal(ok.status, 302);
  assert.ok(new URL(ok.headers.get("Location")).searchParams.get("code"));
  const replay = await postAuthorize(env, await approveParams(client, { consent_transaction: txn }));
  assert.equal(replay.status, 403);
});

test("a consent transaction cannot be redeemed as an authorization code (M-12)", async () => {
  const env = await makeEnv();
  const client = await registerClient(env);
  const txn = await consentTransactionFrom(await authorize(env, client));
  for (const code of [txn, txn.split(".")[0]]) {
    const res = await tokenRequest(env, client, { grant_type: "authorization_code", code,
      redirect_uri: "https://partner.example/callback", code_verifier: VERIFIER });
    assert.equal(res.status, 400);
  }
});

test("OIDC client create/disable are written to the admin audit log (S-M6)", async () => {
  const env = await makeEnv();
  const audit = [];
  const writeAdminAudit = async (_env, _session, action, target, details) => {
    audit.push({ action, target, details });
  };
  const createUrl = new URL("https://securechat.example/api/admin/oauth-clients");
  const created = await handleOauthAdmin(
    new Request(createUrl, { method: "POST",
      body: JSON.stringify({ name: "Partner Service", redirectUris: ["https://partner.example/callback"] }) }),
    env, { ...deps(createUrl), writeAdminAudit });
  assert.equal(created.status, 201);
  const client = await created.json();
  assert.equal(audit.length, 1);
  assert.equal(audit[0].action, "oauth_client.create");
  assert.equal(audit[0].details.clientId, client.clientId);
  assert.equal(audit[0].details.confidential, true);
  assert.ok(!JSON.stringify(audit).includes(client.clientSecret), "secret must never be audited");

  const disableUrl = new URL("https://securechat.example/api/admin/oauth-clients/" + client.clientId);
  const disabled = await handleOauthAdmin(
    new Request(disableUrl, { method: "DELETE" }), env, { ...deps(disableUrl), writeAdminAudit });
  assert.equal(disabled.status, 200);
  assert.equal(audit.length, 2);
  assert.equal(audit[1].action, "oauth_client.disable");
  assert.equal(audit[1].details.clientId, client.clientId);
  assert.equal(audit[1].details.previousStatus, "active");
});

async function rotateSecret(env, clientId, extraDeps = {}) {
  const url = new URL("https://securechat.example/api/admin/oauth-clients/" +
    clientId + "/rotate-secret");
  return handleOauthAdmin(new Request(url, { method: "POST" }), env,
    { ...deps(url), ...extraDeps });
}

test("secret rotation: new secret authenticates, old secret is rejected", async () => {
  const env = await makeEnv();
  const client = await registerClient(env);
  const res = await rotateSecret(env, client.clientId);
  assert.equal(res.status, 200);
  const rotated = await res.json();
  assert.equal(rotated.clientId, client.clientId);
  assert.ok(rotated.clientSecret);
  assert.notEqual(rotated.clientSecret, client.clientSecret);
  assert.deepEqual(rotated.scopes, ["openid", "profile"]);
  const stored = env.DB._clients.get(client.clientId);
  assert.equal(stored.secret_hash, await sha256Hex(rotated.clientSecret));
  // Token endpoint accepts the new secret and rejects the old one.
  const code = await approveAndGetCode(env, client);
  const oldRes = await tokenRequest(env, client, { grant_type: "authorization_code", code,
    redirect_uri: "https://partner.example/callback", code_verifier: VERIFIER });
  assert.equal(oldRes.status, 401);
  assert.equal((await oldRes.json()).error, "invalid_client");
  // The failed client authentication above does not consume the code.
  const newRes = await tokenRequest(env,
    { clientId: client.clientId, clientSecret: rotated.clientSecret },
    { grant_type: "authorization_code", code,
      redirect_uri: "https://partner.example/callback", code_verifier: VERIFIER });
  assert.equal(newRes.status, 200);
});

test("secret rotation rejects unknown, disabled, and public clients without changes", async () => {
  const env = await makeEnv();
  const client = await registerClient(env);
  const before = env.DB._clients.get(client.clientId).secret_hash;

  const unknown = await rotateSecret(env, "sc_unknownclient123");
  assert.equal(unknown.status, 404);
  assert.equal((await unknown.json()).error, "CLIENT_NOT_FOUND");

  // Public client: registered without a secret.
  const url = new URL("https://securechat.example/api/admin/oauth-clients");
  const pubRes = await handleOauthAdmin(new Request(url, { method: "POST",
    body: JSON.stringify({ name: "Public App", publicClient: true,
      redirectUris: ["https://partner.example/callback"] }) }), env, deps(url));
  assert.equal(pubRes.status, 201);
  const pub = await pubRes.json();
  assert.equal(pub.clientSecret, null);
  const pubRotate = await rotateSecret(env, pub.clientId);
  assert.equal(pubRotate.status, 400);
  assert.equal((await pubRotate.json()).error, "CLIENT_NOT_CONFIDENTIAL");
  assert.equal(env.DB._clients.get(pub.clientId).secret_hash, null);

  // Disabled client.
  const disableUrl = new URL("https://securechat.example/api/admin/oauth-clients/" + client.clientId);
  const disabled = await handleOauthAdmin(
    new Request(disableUrl, { method: "DELETE" }), env, deps(disableUrl));
  assert.equal(disabled.status, 200);
  const disabledRotate = await rotateSecret(env, client.clientId);
  assert.equal(disabledRotate.status, 400);
  assert.equal((await disabledRotate.json()).error, "CLIENT_DISABLED");
  assert.equal(env.DB._clients.get(client.clientId).secret_hash, before);
});

test("secret rotation is audited without the secret; audit failure restores old secret", async () => {
  const env = await makeEnv();
  const client = await registerClient(env);
  const audit = [];
  const writeAdminAudit = async (_env, _session, action, target, details) => {
    audit.push({ action, target, details });
  };
  const res = await rotateSecret(env, client.clientId, { writeAdminAudit });
  assert.equal(res.status, 200);
  const rotated = await res.json();
  assert.equal(audit.length, 1);
  assert.equal(audit[0].action, "oauth_client.rotate_secret");
  assert.equal(audit[0].details.clientId, client.clientId);
  assert.ok(!JSON.stringify(audit).includes(rotated.clientSecret),
    "secret must never be audited");

  // If auditing fails, the previous secret stays in effect.
  const hashBefore = env.DB._clients.get(client.clientId).secret_hash;
  const failing = await rotateSecret(env, client.clientId, {
    writeAdminAudit: async () => { throw new Error("audit down"); }
  });
  assert.equal(failing.status, 500);
  assert.equal(env.DB._clients.get(client.clientId).secret_hash, hashBefore);
});

test("index wiring passes audit + subject-only claim buckets (S-M3/S-M6)", () => {
  const index = readFileSync(new URL("../worker/index.js", import.meta.url), "utf8");
  assert.match(index, /handleOauthAdmin\(request, env, \{ url, session: admin, readJson, writeAdminAudit \}\)/);
  assert.match(index, /"crypto-otk-claim-requester", 30, me, \{ subjectOnly: true \}/);
  assert.match(index, /handleCryptoApi\(request, env, session, \{ url, now, ctx, checkRateLimit \}\)/);
});

test("consent page follows Accept-Language and defaults to Japanese", async () => {
  const env = await makeEnv();
  const client = await registerClient(env);
  const params = new URLSearchParams({ response_type: "code", client_id: client.clientId,
    redirect_uri: "https://partner.example/callback", scope: "openid profile",
    state: "xyz", nonce: "n-1", code_challenge: await challenge(), code_challenge_method: "S256" });
  const english = await call(env, "/oauth/authorize?" + params,
    { headers: { "Accept-Language": "en-US,en;q=0.9,ja;q=0.8" } });
  assert.equal(english.status, 200);
  const englishHtml = await english.text();
  assert.match(englishHtml, /<html lang="en">/);
  assert.match(englishHtml, /Log in with SecureChat/);
  assert.match(englishHtml, />Allow</);
  assert.doesNotMatch(englishHtml, /許可する/);
  const japanese = await call(env, "/oauth/authorize?" + params);
  const japaneseHtml = await japanese.text();
  assert.match(japaneseHtml, /<html lang="ja">/);
  assert.match(japaneseHtml, /SecureChatでログイン/);
});
