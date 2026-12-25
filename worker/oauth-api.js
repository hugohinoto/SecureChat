// OIDC provider for contracted services only (admin-registered clients).
// Fully isolated from chat paths: when signing keys are not configured or the
// 0024 migration is not applied, every OIDC route fails closed with 503 and
// existing chat behavior is untouched.
const encoder = new TextEncoder();
const CODE_TTL_MS = 5 * 60 * 1000;
const ACCESS_TTL_MS = 60 * 60 * 1000;
const REFRESH_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const ID_TOKEN_TTL_SECONDS = 600;
const CONSENT_TRANSACTION_TTL_MS = 10 * 60 * 1000;
const ALLOWED_SCOPES = new Set(["openid", "profile"]);

function b64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function b64urlJson(value) { return b64url(encoder.encode(JSON.stringify(value))); }
function randomToken() { return b64url(crypto.getRandomValues(new Uint8Array(32))); }
async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function sha256B64url(value) {
  return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value))));
}
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function json(data, status = 200, headers = {}) {
  return Response.json(data, { status, headers: { "Cache-Control": "no-store", ...headers } });
}
function oauthError(error, description, status = 400) {
  return json({ error, error_description: description }, status);
}
function unavailable() {
  return oauthError("temporarily_unavailable", "OIDC is not configured on this server.", 503);
}

function oidcConfig(env) {
  const rawKey = env.SECURECHAT_OIDC_SIGNING_KEY_JWK;
  const subjectSecret = env.SECURECHAT_OIDC_SUBJECT_SECRET;
  if (typeof rawKey !== "string" || !rawKey || typeof subjectSecret !== "string" || subjectSecret.length < 32) return null;
  let jwk;
  try { jwk = JSON.parse(rawKey); } catch { return null; }
  if (!jwk || jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y || !jwk.d) return null;
  return { jwk, kid: typeof jwk.kid === "string" && jwk.kid ? jwk.kid : "securechat-oidc-1", subjectSecret };
}
function issuer(env, url) {
  const configured = env.SECURECHAT_OIDC_ISSUER;
  return typeof configured === "string" && /^https:\/\/[^/]+$/.test(configured) ? configured : url.origin;
}
async function publicJwks(env, config) {
  const keys = [{ kty: "EC", crv: "P-256", x: config.jwk.x, y: config.jwk.y, kid: config.kid, use: "sig", alg: "ES256" }];
  const prev = env.SECURECHAT_OIDC_PREVIOUS_PUBLIC_JWK;
  if (typeof prev === "string" && prev) {
    try {
      const p = JSON.parse(prev);
      if (p?.kty === "EC" && p.crv === "P-256" && p.x && p.y && !p.d) {
        keys.push({ kty: "EC", crv: "P-256", x: p.x, y: p.y, kid: p.kid || "securechat-oidc-previous", use: "sig", alg: "ES256" });
      }
    } catch { /* ignore malformed rotation key */ }
  }
  return keys;
}
export async function pairwiseSubject(env, clientId, userId) {
  const config = oidcConfig(env);
  if (!config) throw new Error("OIDC_NOT_CONFIGURED");
  const key = await crypto.subtle.importKey("raw", encoder.encode(config.subjectSecret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key,
    encoder.encode("SecureChat OIDC subject:v1\n" + clientId + "\n" + userId));
  return b64url(new Uint8Array(mac));
}
async function signIdToken(env, config, claims) {
  const key = await crypto.subtle.importKey("jwk", config.jwk,
    { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const signingInput = b64urlJson({ alg: "ES256", typ: "JWT", kid: config.kid }) + "." + b64urlJson(claims);
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, encoder.encode(signingInput));
  return signingInput + "." + b64url(new Uint8Array(signature));
}

function parseScopes(raw, client) {
  const scopes = [...new Set(String(raw || "").split(/\s+/).filter(Boolean))];
  if (!scopes.includes("openid")) return null;
  if (scopes.some((s) => !ALLOWED_SCOPES.has(s))) return null;
  const allowed = new Set(String(client.allowed_scopes || "openid profile").split(/\s+/));
  if (scopes.some((s) => !allowed.has(s))) return null;
  return scopes;
}
function scopeCovered(granted, requested) {
  const set = new Set(String(granted || "").split(/\s+/).filter(Boolean));
  return requested.every((s) => set.has(s));
}
async function loadClient(env, clientId) {
  if (typeof clientId !== "string" || !/^[A-Za-z0-9_-]{8,128}$/.test(clientId)) return null;
  const client = await env.DB.prepare(
    "SELECT client_id, secret_hash, name, redirect_uris_json, allowed_scopes, status FROM oauth_clients WHERE client_id=?"
  ).bind(clientId).first();
  if (!client || client.status !== "active") return null;
  try { client.redirectUris = JSON.parse(client.redirect_uris_json); } catch { return null; }
  if (!Array.isArray(client.redirectUris)) return null;
  return client;
}
function redirectWith(redirectUri, params) {
  const target = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null) target.searchParams.set(k, v);
  return new Response(null, { status: 302, headers: { Location: target.toString(), "Cache-Control": "no-store" } });
}
async function issueCode(env, { client, userId, redirectUri, scopes, nonce, codeChallenge, now }) {
  const code = randomToken();
  await env.DB.prepare(
    "INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, scope, nonce, code_challenge, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(await sha256Hex(code), client.client_id, userId, redirectUri, scopes.join(" "),
    nonce || null, codeChallenge, now + CODE_TTL_MS).run();
  return code;
}
async function hmacBytes(secret, message) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(message)));
}
// Consent transaction (audit M-12): the consent POST must present a short-
// lived, single-use token that was issued together with the consent page
// and is bound to the session, client, redirect_uri, scope, nonce,
// code_challenge and state shown on that page. Without it, a POST forged
// or replayed outside the displayed consent is rejected even if it passes
// the same-origin check.
//
// Storage reuses oauth_codes (no new table / migration, D1 capacity: one
// row per consent page, 10-minute TTL, swept by the existing expired-code
// cleanup). The row's code_hash is an HMAC of the transaction id under the
// subject secret, never a plain SHA-256, so a consent transaction can
// never be presented at the token endpoint as an authorization code (the
// token endpoint looks codes up by SHA-256 of the presented value), and an
// authorization code can never be consumed as a consent transaction.
async function issueConsentTransaction(env, config, { session, sessionToken, client, redirectUri, scopes, params, now }) {
  const transactionId = randomToken();
  const codeHash = [...await hmacBytes(config.subjectSecret,
    "SecureChat OIDC consent transaction:v1\n" + transactionId)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
  await env.DB.prepare(
    "INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, scope, nonce, code_challenge, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(codeHash, client.client_id, session.id, redirectUri, scopes.join(" "),
    params.nonce || null, params.code_challenge, now + CONSENT_TRANSACTION_TTL_MS).run();
  const signature = b64url(await hmacBytes(config.subjectSecret,
    "SecureChat OIDC consent transaction bind:v1\n" + transactionId + "\n" + session.id +
    "\n" + await sha256Hex(sessionToken || "") + "\n" + (params.state || "")));
  return transactionId + "." + signature;
}
async function consumeConsentTransaction(env, config, { session, sessionToken, client, redirectUri, scopes, params, now }) {
  const presented = typeof params.consent_transaction === "string" ? params.consent_transaction : "";
  const dot = presented.indexOf(".");
  if (dot < 1) return false;
  const transactionId = presented.slice(0, dot);
  const signature = presented.slice(dot + 1);
  if (!/^[A-Za-z0-9_-]{32,128}$/.test(transactionId)) return false;
  const expected = b64url(await hmacBytes(config.subjectSecret,
    "SecureChat OIDC consent transaction bind:v1\n" + transactionId + "\n" + session.id +
    "\n" + await sha256Hex(sessionToken || "") + "\n" + (params.state || "")));
  if (!timingSafeEqual(signature, expected)) return false;
  const codeHash = [...await hmacBytes(config.subjectSecret,
    "SecureChat OIDC consent transaction:v1\n" + transactionId)]
    .map((b) => b.toString(16).padStart(2, "0")).join("");
  // Atomic single use, bound to exactly what the consent page displayed.
  const consumed = await env.DB.prepare(
    "UPDATE oauth_codes SET used_at=? WHERE code_hash=? AND used_at IS NULL AND expires_at>? AND client_id=? AND user_id=? AND redirect_uri=? AND scope=? AND nonce IS ? AND code_challenge=?"
  ).bind(now, codeHash, now, client.client_id, session.id, redirectUri,
    scopes.join(" "), params.nonce || null, params.code_challenge).run();
  return Number(consumed.meta?.changes || 0) === 1;
}
async function issueTokens(env, config, url, { client, userId, scopes, nonce, familyId, now }) {
  const access = randomToken(), refresh = randomToken();
  const family = familyId || crypto.randomUUID();
  await env.DB.batch([
    env.DB.prepare("INSERT INTO oauth_tokens (token_hash, kind, client_id, user_id, scope, family_id, expires_at, created_at) VALUES (?, 'access', ?, ?, ?, ?, ?, ?)")
      .bind(await sha256Hex(access), client.client_id, userId, scopes.join(" "), family, now + ACCESS_TTL_MS, now),
    env.DB.prepare("INSERT INTO oauth_tokens (token_hash, kind, client_id, user_id, scope, family_id, expires_at, created_at) VALUES (?, 'refresh', ?, ?, ?, ?, ?, ?)")
      .bind(await sha256Hex(refresh), client.client_id, userId, scopes.join(" "), family, now + REFRESH_TTL_MS, now)
  ]);
  const iat = Math.floor(now / 1000);
  const idToken = await signIdToken(env, config, {
    iss: issuer(env, url), sub: await pairwiseSubject(env, client.client_id, userId),
    aud: client.client_id, iat, exp: iat + ID_TOKEN_TTL_SECONDS,
    ...(nonce ? { nonce } : {})
  });
  return {
    access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL_MS / 1000,
    refresh_token: refresh, id_token: idToken, scope: scopes.join(" ")
  };
}
async function authenticateClient(env, request, form) {
  let clientId = form.get("client_id") || "";
  let secret = form.get("client_secret") || "";
  const basic = request.headers.get("Authorization") || "";
  if (basic.startsWith("Basic ")) {
    try {
      const decoded = atob(basic.slice(6));
      const sep = decoded.indexOf(":");
      if (sep > 0) { clientId = decodeURIComponent(decoded.slice(0, sep)); secret = decodeURIComponent(decoded.slice(sep + 1)); }
    } catch { return null; }
  }
  const client = await loadClient(env, clientId);
  if (!client) return null;
  if (client.secret_hash) {
    if (!secret || !timingSafeEqual(await sha256Hex(secret), client.secret_hash)) return null;
  }
  return client;
}
function validRedirectUri(uri) {
  if (typeof uri !== "string" || uri.length > 2048) return false;
  let parsed;
  try { parsed = new URL(uri); } catch { return false; }
  if (parsed.hash) return false;
  if (parsed.protocol === "https:") return true;
  return parsed.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
}

// The consent screen is server-rendered and cannot read the language stored
// in localStorage, so it follows the browser's Accept-Language instead.
const CONSENT_TEXT = {
  ja: {
    title: "SecureChatでログイン",
    request: (name, origin, userId) => `<strong>${name}</strong>（${origin}）が、あなたのアカウント（@${userId}）でのログインを求めています。`,
    sharedInfo: "許可する情報: ",
    scopeOpenid: "ログイン（本人確認）",
    scopeProfile: "プロフィール（ユーザーID・アバター）",
    scopeSeparator: "、",
    neverShared: "パスワードやチャットの内容が共有されることはありません。",
    approve: "許可する",
    cancel: "キャンセル",
    errorTitle: "ログインできません",
    errors: {
      "このリクエストは許可されていません。": "このリクエストは許可されていません。",
      "同意画面の有効期限が切れているか、表示内容と一致しません。最初からやり直してください。": "同意画面の有効期限が切れているか、表示内容と一致しません。最初からやり直してください。",
      "不明なサービスです。": "不明なサービスです。",
      "リダイレクト先が登録内容と一致しません。": "リダイレクト先が登録内容と一致しません。"
    }
  },
  en: {
    title: "Log in with SecureChat",
    request: (name, origin, userId) => `<strong>${name}</strong> (${origin}) is requesting to log in with your account (@${userId}).`,
    sharedInfo: "Information to share: ",
    scopeOpenid: "Login (identity verification)",
    scopeProfile: "Profile (user ID and avatar)",
    scopeSeparator: ", ",
    neverShared: "Your password and chat contents are never shared.",
    approve: "Allow",
    cancel: "Cancel",
    errorTitle: "Unable to log in",
    errors: {
      "このリクエストは許可されていません。": "This request is not allowed.",
      "同意画面の有効期限が切れているか、表示内容と一致しません。最初からやり直してください。": "The consent screen has expired or does not match what was shown. Please start over.",
      "不明なサービスです。": "Unknown service.",
      "リダイレクト先が登録内容と一致しません。": "The redirect destination does not match the registered one."
    }
  },
  zh: {
    title: "使用 SecureChat 登录",
    request: (name, origin, userId) => `<strong>${name}</strong>（${origin}）请求使用您的账户（@${userId}）登录。`,
    sharedInfo: "将共享的信息：",
    scopeOpenid: "登录（身份验证）",
    scopeProfile: "个人资料（用户 ID 和头像）",
    scopeSeparator: "、",
    neverShared: "您的密码和聊天内容绝不会被共享。",
    approve: "允许",
    cancel: "取消",
    errorTitle: "无法登录",
    errors: {
      "このリクエストは許可されていません。": "不允许此请求。",
      "同意画面の有効期限が切れているか、表示内容と一致しません。最初からやり直してください。": "同意页面已过期或与显示内容不一致。请重新开始。",
      "不明なサービスです。": "未知服务。",
      "リダイレクト先が登録内容と一致しません。": "重定向目标与注册内容不一致。"
    }
  },
  ko: {
    title: "SecureChat으로 로그인",
    request: (name, origin, userId) => `<strong>${name}</strong>(${origin})이(가) 회원님의 계정(@${userId})으로 로그인을 요청하고 있습니다.`,
    sharedInfo: "공유할 정보: ",
    scopeOpenid: "로그인(본인 확인)",
    scopeProfile: "프로필(사용자 ID 및 아바타)",
    scopeSeparator: ", ",
    neverShared: "비밀번호와 채팅 내용은 공유되지 않습니다.",
    approve: "허용",
    cancel: "취소",
    errorTitle: "로그인할 수 없습니다",
    errors: {
      "このリクエストは許可されていません。": "이 요청은 허용되지 않습니다.",
      "同意画面の有効期限が切れているか、表示内容と一致しません。最初からやり直してください。": "동의 화면이 만료되었거나 표시 내용과 일치하지 않습니다. 처음부터 다시 시도하세요.",
      "不明なサービスです。": "알 수 없는 서비스입니다.",
      "リダイレクト先が登録内容と一致しません。": "리디렉션 대상이 등록된 내용과 일치하지 않습니다."
    }
  },
  es: {
    title: "Iniciar sesión con SecureChat",
    request: (name, origin, userId) => `<strong>${name}</strong> (${origin}) solicita iniciar sesión con tu cuenta (@${userId}).`,
    sharedInfo: "Información que se compartirá: ",
    scopeOpenid: "Inicio de sesión (verificación de identidad)",
    scopeProfile: "Perfil (ID de usuario y avatar)",
    scopeSeparator: ", ",
    neverShared: "Tu contraseña y el contenido de tus chats nunca se comparten.",
    approve: "Permitir",
    cancel: "Cancelar",
    errorTitle: "No se puede iniciar sesión",
    errors: {
      "このリクエストは許可されていません。": "Esta solicitud no está permitida.",
      "同意画面の有効期限が切れているか、表示内容と一致しません。最初からやり直してください。": "La pantalla de consentimiento ha caducado o no coincide con lo mostrado. Vuelve a empezar.",
      "不明なサービスです。": "Servicio desconocido.",
      "リダイレクト先が登録内容と一致しません。": "El destino de redirección no coincide con el registrado."
    }
  }
};
function consentLocale(request) {
  const header = request?.headers?.get?.("Accept-Language") || "";
  for (const part of header.split(",")) {
    const base = part.trim().split(";")[0].trim().toLowerCase().split("-")[0];
    if (Object.hasOwn(CONSENT_TEXT, base)) return base;
  }
  return "ja";
}

function consentPage({ client, redirectUri, scopes, params, userId, locale = "ja" }) {
  const text = CONSENT_TEXT[locale] || CONSENT_TEXT.ja;
  const hidden = Object.entries(params)
    .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`).join("");
  const scopeText = scopes.map((s) => s === "openid" ? text.scopeOpenid : text.scopeProfile).join(text.scopeSeparator);
  const origin = new URL(redirectUri).origin;
  const html = `<!doctype html><html lang="${locale}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(text.title)}</title></head>
<body><main><h1>${escapeHtml(text.title)}</h1>
<p>${text.request(escapeHtml(client.name), escapeHtml(origin), escapeHtml(userId))}</p>
<p>${escapeHtml(text.sharedInfo)}${escapeHtml(scopeText)}</p>
<p>${escapeHtml(text.neverShared)}</p>
<form method="post" action="/oauth/authorize">${hidden}
<button type="submit" name="decision" value="approve">${escapeHtml(text.approve)}</button>
<button type="submit" name="decision" value="deny">${escapeHtml(text.cancel)}</button>
</form></main></body></html>`;
  return new Response(html, {
    headers: {
      "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
      "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": `default-src 'none'; form-action 'self' ${origin}; frame-ancestors 'none'; base-uri 'none'`
    }
  });
}
function htmlError(message, status = 400, locale = "ja") {
  const text = CONSENT_TEXT[locale] || CONSENT_TEXT.ja;
  const localized = text.errors[message] || message;
  return new Response(`<!doctype html><html lang="${locale}"><head><meta charset="utf-8"><title>SecureChat</title></head><body><main><h1>${escapeHtml(text.errorTitle)}</h1><p>${escapeHtml(localized)}</p></main></body></html>`, {
    status,
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
      "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'" }
  });
}

async function validateAuthorizeParams(env, params) {
  const client = await loadClient(env, params.client_id || "");
  if (!client) return { fatal: "不明なサービスです。" };
  const redirectUri = params.redirect_uri || "";
  if (!client.redirectUris.includes(redirectUri)) return { fatal: "リダイレクト先が登録内容と一致しません。" };
  const fail = (error, description) => ({ redirectError: { error, description, redirectUri, state: params.state } });
  if (params.response_type !== "code") return fail("unsupported_response_type", "response_type must be code");
  const scopes = parseScopes(params.scope, client);
  if (!scopes) return fail("invalid_scope", "scope must include openid and only allowed scopes");
  if (params.code_challenge_method !== "S256" || !/^[A-Za-z0-9_-]{43,128}$/.test(params.code_challenge || "")) {
    return fail("invalid_request", "PKCE S256 code_challenge is required");
  }
  if ((params.state || "").length > 512 || (params.nonce || "").length > 512) {
    return fail("invalid_request", "state/nonce too long");
  }
  return { client, redirectUri, scopes };
}

export async function handleOauthApi(request, env, deps) {
  const { url, getSession, readCookie, sameOrigin, checkRateLimit } = deps;
  const path = url.pathname, method = request.method, now = Date.now();
  const isOauthPath = path === "/.well-known/openid-configuration" || path.startsWith("/oauth/") ||
    path.startsWith("/api/oauth/") || path.startsWith("/api/admin/oauth-clients");
  if (!isOauthPath) return null;
  const config = oidcConfig(env);
  if (!config) return unavailable();
  try {
    return await route(request, env, deps, config, path, method, now);
  } catch (error) {
    if (String(error?.message || "").includes("no such table")) return unavailable();
    console.error("OIDC request failed");
    return oauthError("server_error", "Internal error.", 500);
  }
}

async function route(request, env, deps, config, path, method, now) {
  const { url, getSession, readCookie, sameOrigin, checkRateLimit } = deps;
  const iss = issuer(env, url);

  if (path === "/.well-known/openid-configuration" && method === "GET") {
    return json({
      issuer: iss,
      authorization_endpoint: iss + "/oauth/authorize",
      token_endpoint: iss + "/oauth/token",
      userinfo_endpoint: iss + "/oauth/userinfo",
      jwks_uri: iss + "/oauth/jwks.json",
      revocation_endpoint: iss + "/oauth/revoke",
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      subject_types_supported: ["pairwise"],
      id_token_signing_alg_values_supported: ["ES256"],
      scopes_supported: ["openid", "profile"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"]
    });
  }
  if (path === "/oauth/jwks.json" && method === "GET") {
    return json({ keys: await publicJwks(env, config) }, 200, { "Cache-Control": "public, max-age=3600" });
  }

  if (path === "/oauth/authorize" && (method === "GET" || method === "POST")) {
    if (!await checkRateLimit(env, request, "oauth-authorize", 60)) {
      return oauthError("temporarily_unavailable", "Too many requests.", 429);
    }
    let params;
    if (method === "GET") params = Object.fromEntries(url.searchParams);
    else {
      if (!sameOrigin(request)) return htmlError("このリクエストは許可されていません。", 403, consentLocale(request));
      params = Object.fromEntries(new URLSearchParams(await request.text()));
    }
    const validated = await validateAuthorizeParams(env, params);
    if (validated.fatal) return htmlError(validated.fatal, 400, consentLocale(request));
    if (validated.redirectError) {
      const e = validated.redirectError;
      return redirectWith(e.redirectUri, { error: e.error, error_description: e.description, state: e.state });
    }
    const { client, redirectUri, scopes } = validated;
    const session = await getSession(env, readCookie(request));
    if (!session) {
      if (params.prompt === "none") {
        return redirectWith(redirectUri, { error: "login_required", state: params.state });
      }
      const { decision: _decision, consent_transaction: _txn, ...backParams } = params;
      const back = "/oauth/authorize?" + new URLSearchParams(backParams).toString();
      return new Response(null, { status: 302, headers: {
        Location: "/#oauth=" + encodeURIComponent(back), "Cache-Control": "no-store" } });
    }
    const approve = async () => {
      await env.DB.prepare(
        "INSERT INTO oauth_consents (user_id, client_id, scope, granted_at) VALUES (?, ?, ?, ?) ON CONFLICT(user_id, client_id) DO UPDATE SET scope=excluded.scope, granted_at=excluded.granted_at"
      ).bind(session.id, client.client_id, scopes.join(" "), now).run();
      const code = await issueCode(env, { client, userId: session.id, redirectUri, scopes,
        nonce: params.nonce, codeChallenge: params.code_challenge, now });
      return redirectWith(redirectUri, { code, state: params.state });
    };
    if (method === "POST") {
      const bound = await consumeConsentTransaction(env, config, {
        session, sessionToken: readCookie(request), client, redirectUri, scopes, params, now
      });
      if (!bound) {
        return htmlError("同意画面の有効期限が切れているか、表示内容と一致しません。最初からやり直してください。", 403, consentLocale(request));
      }
      if (params.decision === "approve") return approve();
      return redirectWith(redirectUri, { error: "access_denied", state: params.state });
    }
    if (params.prompt !== "consent") {
      const consent = await env.DB.prepare(
        "SELECT scope FROM oauth_consents WHERE user_id=? AND client_id=?"
      ).bind(session.id, client.client_id).first();
      if (consent && scopeCovered(consent.scope, scopes)) return approve();
    }
    if (params.prompt === "none") {
      return redirectWith(redirectUri, { error: "consent_required", state: params.state });
    }
    const consentTransaction = await issueConsentTransaction(env, config, {
      session, sessionToken: readCookie(request), client, redirectUri, scopes, params, now
    });
    return consentPage({ client, redirectUri, scopes,
      params: { ...params, consent_transaction: consentTransaction }, userId: session.user_id, locale: consentLocale(request) });
  }

  if (path === "/oauth/token" && method === "POST") {
    const form = new URLSearchParams(await request.text());
    if (!await checkRateLimit(env, request, "oauth-token", 60, form.get("client_id") || "")) {
      return oauthError("temporarily_unavailable", "Too many requests.", 429);
    }
    const client = await authenticateClient(env, request, form);
    if (!client) return oauthError("invalid_client", "Client authentication failed.", 401);
    const grant = form.get("grant_type");
    if (grant === "authorization_code") {
      const code = form.get("code") || "";
      const row = await env.DB.prepare("SELECT * FROM oauth_codes WHERE code_hash=?")
        .bind(await sha256Hex(code)).first();
      if (!row || row.client_id !== client.client_id) return oauthError("invalid_grant", "Invalid authorization code.");
      // Consume atomically first: a failed PKCE/redirect check burns the code.
      const consumed = await env.DB.prepare(
        "UPDATE oauth_codes SET used_at=? WHERE code_hash=? AND used_at IS NULL AND expires_at>?"
      ).bind(now, row.code_hash, now).run();
      if (Number(consumed.meta?.changes || 0) !== 1) return oauthError("invalid_grant", "Code expired or already used.");
      if (form.get("redirect_uri") !== row.redirect_uri) return oauthError("invalid_grant", "redirect_uri mismatch.");
      const verifier = form.get("code_verifier") || "";
      if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) ||
          !timingSafeEqual(await sha256B64url(verifier), row.code_challenge)) {
        return oauthError("invalid_grant", "PKCE verification failed.");
      }
      return json(await issueTokens(env, config, url, { client, userId: row.user_id,
        scopes: row.scope.split(" "), nonce: row.nonce, now }));
    }
    if (grant === "refresh_token") {
      const presented = form.get("refresh_token") || "";
      const row = await env.DB.prepare("SELECT * FROM oauth_tokens WHERE token_hash=? AND kind='refresh'")
        .bind(await sha256Hex(presented)).first();
      if (!row || row.client_id !== client.client_id) return oauthError("invalid_grant", "Invalid refresh token.");
      if (row.revoked_at) {
        // Reuse of a rotated/revoked refresh token: kill the whole family.
        await env.DB.prepare("UPDATE oauth_tokens SET revoked_at=? WHERE family_id=? AND revoked_at IS NULL")
          .bind(now, row.family_id).run();
        return oauthError("invalid_grant", "Refresh token reuse detected; token family revoked.");
      }
      if (row.expires_at <= now) return oauthError("invalid_grant", "Refresh token expired.");
      const rotated = await env.DB.prepare(
        "UPDATE oauth_tokens SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL"
      ).bind(now, row.token_hash).run();
      if (Number(rotated.meta?.changes || 0) !== 1) return oauthError("invalid_grant", "Invalid refresh token.");
      return json(await issueTokens(env, config, url, { client, userId: row.user_id,
        scopes: row.scope.split(" "), familyId: row.family_id, now }));
    }
    return oauthError("unsupported_grant_type", "Only authorization_code and refresh_token are supported.");
  }

  if (path === "/oauth/userinfo" && method === "GET") {
    const auth = request.headers.get("Authorization") || "";
    if (!auth.startsWith("Bearer ")) return oauthError("invalid_token", "Bearer token required.", 401);
    const row = await env.DB.prepare(
      "SELECT t.client_id, t.user_id, t.scope, u.user_id AS login_id, u.avatar_key FROM oauth_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.kind='access' AND t.revoked_at IS NULL AND t.expires_at>?"
    ).bind(await sha256Hex(auth.slice(7)), now).first();
    if (!row) return oauthError("invalid_token", "Token expired or revoked.", 401);
    const claims = { sub: await pairwiseSubject(env, row.client_id, row.user_id) };
    if (scopeCovered(row.scope, ["profile"])) {
      claims.preferred_username = row.login_id;
      claims.name = row.login_id;
      claims.avatar_key = row.avatar_key || "blue";
    }
    return json(claims);
  }

  if (path === "/oauth/revoke" && method === "POST") {
    const form = new URLSearchParams(await request.text());
    if (!await checkRateLimit(env, request, "oauth-revoke", 30, form.get("client_id") || "")) {
      return oauthError("temporarily_unavailable", "Too many requests.", 429);
    }
    const client = await authenticateClient(env, request, form);
    if (!client) return oauthError("invalid_client", "Client authentication failed.", 401);
    const row = await env.DB.prepare("SELECT kind, family_id FROM oauth_tokens WHERE token_hash=? AND client_id=?")
      .bind(await sha256Hex(form.get("token") || ""), client.client_id).first();
    if (row?.kind === "refresh") {
      await env.DB.prepare("UPDATE oauth_tokens SET revoked_at=? WHERE family_id=? AND revoked_at IS NULL")
        .bind(now, row.family_id).run();
    } else if (row) {
      await env.DB.prepare("UPDATE oauth_tokens SET revoked_at=? WHERE token_hash=?")
        .bind(now, await sha256Hex(form.get("token") || "")).run();
    }
    return new Response(null, { status: 200, headers: { "Cache-Control": "no-store" } });
  }

  // Linked-service list is admin-only (operator policy): non-admin users
  // must not see which contracted services exist. The authorize/consent
  // flow itself is unchanged, so signing in to a linked service still works.
  if (path === "/api/oauth/connections" && method === "GET") {
    const session = await getSession(env, readCookie(request));
    if (!session) return json({ error: "UNAUTHENTICATED" }, 401);
    if (Number(session.is_admin) !== 1) return json({ error: "ADMIN_REQUIRED" }, 403);
    const rows = await env.DB.prepare(
      "SELECT c.client_id, c.name, o.scope, o.granted_at FROM oauth_consents o JOIN oauth_clients c ON c.client_id=o.client_id WHERE o.user_id=? ORDER BY o.granted_at DESC"
    ).bind(session.id).all();
    return json({ connections: (rows.results || []).map((r) => ({
      clientId: r.client_id, name: r.name, scope: r.scope, grantedAt: r.granted_at })) });
  }
  const connectionMatch = path.match(/^\/api\/oauth\/connections\/([A-Za-z0-9_-]{8,128})$/);
  if (connectionMatch && method === "DELETE") {
    if (!sameOrigin(request)) return json({ error: "ORIGIN_REJECTED" }, 403);
    const session = await getSession(env, readCookie(request));
    if (!session) return json({ error: "UNAUTHENTICATED" }, 401);
    if (Number(session.is_admin) !== 1) return json({ error: "ADMIN_REQUIRED" }, 403);
    await env.DB.batch([
      env.DB.prepare("DELETE FROM oauth_consents WHERE user_id=? AND client_id=?").bind(session.id, connectionMatch[1]),
      env.DB.prepare("UPDATE oauth_tokens SET revoked_at=? WHERE user_id=? AND client_id=? AND revoked_at IS NULL")
        .bind(now, session.id, connectionMatch[1])
    ]);
    return json({ ok: true });
  }
  return oauthError("invalid_request", "Unknown OIDC endpoint.", 404);
}

// Admin client management. Caller (index.js) has already enforced admin
// authentication, password age, recent-login gate and rate limiting.
export async function handleOauthAdmin(request, env, deps) {
  const { url, session, readJson, writeAdminAudit } = deps;
  const path = url.pathname, method = request.method, now = Date.now();
  if (!path.startsWith("/api/admin/oauth-clients")) return null;
  if (!oidcConfig(env)) return unavailable();
  try {
    if (path === "/api/admin/oauth-clients" && method === "GET") {
      const rows = await env.DB.prepare(
        "SELECT client_id, name, redirect_uris_json, allowed_scopes, status, created_at, secret_hash IS NOT NULL AS confidential FROM oauth_clients ORDER BY created_at DESC"
      ).all();
      return json({ clients: (rows.results || []).map((r) => ({
        clientId: r.client_id, name: r.name, redirectUris: JSON.parse(r.redirect_uris_json),
        allowedScopes: r.allowed_scopes, status: r.status, createdAt: r.created_at,
        confidential: !!r.confidential })) });
    }
    if (path === "/api/admin/oauth-clients" && method === "POST") {
      let body;
      try { body = await readJson(request); } catch (error) { return json({ error: error.message }, 400); }
      const name = typeof body?.name === "string" ? body.name.trim() : "";
      const redirectUris = Array.isArray(body?.redirectUris) ? body.redirectUris : [];
      if (!name || name.length > 100) return json({ error: "INVALID_CLIENT_NAME" }, 400);
      if (!redirectUris.length || redirectUris.length > 10 || !redirectUris.every(validRedirectUri)) {
        return json({ error: "INVALID_REDIRECT_URIS" }, 400);
      }
      const scopes = parseScopes(body?.scopes || "openid profile", { allowed_scopes: "openid profile" });
      if (!scopes) return json({ error: "INVALID_SCOPE" }, 400);
      const clientId = "sc_" + randomToken().slice(0, 32);
      const secret = body?.publicClient ? null : randomToken();
      await env.DB.prepare(
        "INSERT INTO oauth_clients (client_id, secret_hash, name, redirect_uris_json, allowed_scopes, status, created_by, created_at) VALUES (?, ?, ?, ?, ?, 'active', ?, ?)"
      ).bind(clientId, secret ? await sha256Hex(secret) : null, name,
        JSON.stringify(redirectUris), scopes.join(" "), session.id, now).run();
      // Audit client issuance (audit S-M6). The secret itself is never
      // logged. If auditing fails, remove the just-created client rather
      // than leave an unaudited credential whose secret was never shown.
      if (typeof writeAdminAudit === "function") {
        try {
          await writeAdminAudit(env, session, "oauth_client.create", null, {
            clientId, name, redirectUris, scopes, confidential: !!secret
          });
        } catch (error) {
          await env.DB.prepare("DELETE FROM oauth_clients WHERE client_id=?").bind(clientId).run();
          throw error;
        }
      }
      // The secret is shown exactly once; only its hash is stored.
      return json({ clientId, clientSecret: secret, name, redirectUris, scopes }, 201);
    }
    const rotateMatch = path.match(/^\/api\/admin\/oauth-clients\/([A-Za-z0-9_-]{8,128})\/rotate-secret$/);
    if (rotateMatch && method === "POST") {
      const clientId = rotateMatch[1];
      const existing = await env.DB.prepare(
        "SELECT name, redirect_uris_json, allowed_scopes, status, secret_hash FROM oauth_clients WHERE client_id=?"
      ).bind(clientId).first();
      if (!existing) return json({ error: "CLIENT_NOT_FOUND" }, 404);
      if (existing.status !== "active") return json({ error: "CLIENT_DISABLED" }, 400);
      if (!existing.secret_hash) return json({ error: "CLIENT_NOT_CONFIDENTIAL" }, 400);
      const previousSecretHash = existing.secret_hash;
      const secret = randomToken();
      const secretHash = await sha256Hex(secret);
      // Guarded update: only rotate a still-active confidential client, so a
      // concurrent disable cannot be undone by a stale read above.
      const rotated = await env.DB.prepare(
        "UPDATE oauth_clients SET secret_hash=? WHERE client_id=? AND status='active' AND secret_hash IS NOT NULL"
      ).bind(secretHash, clientId).run();
      if (Number(rotated.meta?.changes || 0) !== 1) {
        return json({ error: "CLIENT_NOT_ROTATABLE" }, 409);
      }
      // Audit rotation (audit S-M6); the secret itself is never logged. If
      // auditing fails, restore the previous hash (mirroring client
      // creation, which removes the unaudited credential) so no unaudited
      // secret that was never shown stays in effect and the partner keeps
      // working with the old secret.
      if (typeof writeAdminAudit === "function") {
        try {
          await writeAdminAudit(env, session, "oauth_client.rotate_secret", null, {
            clientId, name: existing.name
          });
        } catch (error) {
          await env.DB.prepare(
            "UPDATE oauth_clients SET secret_hash=? WHERE client_id=? AND secret_hash=?"
          ).bind(previousSecretHash, clientId, secretHash).run();
          throw error;
        }
      }
      // Existing access/refresh tokens are intentionally left valid: the
      // partner only needs the new secret for future token/refresh calls.
      // The new secret is shown exactly once; only its hash is stored.
      return json({ clientId, clientSecret: secret, name: existing.name,
        redirectUris: JSON.parse(existing.redirect_uris_json),
        scopes: String(existing.allowed_scopes || "openid").split(/\s+/).filter(Boolean) });
    }
    const match = path.match(/^\/api\/admin\/oauth-clients\/([A-Za-z0-9_-]{8,128})$/);
    if (match && method === "DELETE") {
      const existing = await env.DB.prepare(
        "SELECT name, status FROM oauth_clients WHERE client_id=?"
      ).bind(match[1]).first();
      const previousName = existing?.name, previousStatus = existing?.status;
      await env.DB.batch([
        env.DB.prepare("UPDATE oauth_clients SET status='disabled' WHERE client_id=?").bind(match[1]),
        env.DB.prepare("UPDATE oauth_tokens SET revoked_at=? WHERE client_id=? AND revoked_at IS NULL").bind(now, match[1]),
        env.DB.prepare("DELETE FROM oauth_codes WHERE client_id=?").bind(match[1])
      ]);
      // Audit disabling (audit S-M6); revocation above is the safe
      // direction, so it stands even if this audit write were to fail.
      if (existing && typeof writeAdminAudit === "function") {
        await writeAdminAudit(env, session, "oauth_client.disable", null, {
          clientId: match[1], name: previousName, previousStatus
        });
      }
      return json({ ok: true });
    }
    return json({ error: "NOT_FOUND" }, 404);
  } catch (error) {
    if (String(error?.message || "").includes("no such table")) return unavailable();
    console.error("OIDC admin request failed");
    return json({ error: "OAUTH_ADMIN_FAILED" }, 500);
  }
}

export async function cleanupExpiredOauth(env, now) {
  try {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM oauth_codes WHERE expires_at<=?").bind(now),
      env.DB.prepare("DELETE FROM oauth_tokens WHERE expires_at<=?").bind(now)
    ]);
  } catch { /* migration not applied yet; chat cleanup must not fail */ }
}
