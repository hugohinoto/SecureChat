import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const worker = await readFile(new URL("../worker/index.js", import.meta.url), "utf8");
const webPush = await readFile(new URL("../worker/web-push.js", import.meta.url), "utf8");
const secureDrop = await readFile(new URL("../worker/secure-drop.js", import.meta.url), "utf8");
const app = await readFile(new URL("../public/app.js", import.meta.url), "utf8");
const sw = await readFile(new URL("../public/sw.js", import.meta.url), "utf8");

test("password hashing stays within the Cloudflare Workers PBKDF2 ceiling", () => {
  // Workers rejects PBKDF2 counts above 100,000 in deriveBits while Node
  // accepts them, so 600,000 passed every local test and broke production
  // registration with REGISTRATION_UNAVAILABLE. Guard the ceiling here.
  assert.match(worker, /const WORKERS_PBKDF2_MAX_ITERATIONS = 100_000;/);
  assert.match(worker, /const PASSWORD_ITERATIONS = WORKERS_PBKDF2_MAX_ITERATIONS;/);
  assert.doesNotMatch(worker, /PASSWORD_ITERATIONS = 600_000/);
  assert.match(worker, /Math\.min\(iterations, WORKERS_PBKDF2_MAX_ITERATIONS\)/);
  assert.match(worker, /Number\(user\.password_iterations\) < PASSWORD_ITERATIONS/);
  // Auth failures must log the error name so the next runtime-only failure
  // is diagnosable from logs instead of a bare label.
  assert.match(worker, /console\.error\("Account registration failed:", error\?\.name/);
});

test("registration invite consumption uses a unique claim marker", () => {
  assert.match(worker, /const claim = String\(now\) \+ String\(crypto\.getRandomValues/);
  assert.match(worker, /used_at=\? AND expires_at>\?/);
});

test("login is rate limited per account as well as per IP", () => {
  assert.match(worker, /checkRateLimit\(env, request, "login-account", 20, userId\)/);
});

test("admin password change requires a recent login", () => {
  const route = worker.slice(worker.indexOf("/api/auth/admin/change-password"));
  assert.match(route, /ADMIN_REAUTH_REQUIRED/);
});

test("user search escapes LIKE wildcards and is rate limited", () => {
  assert.match(worker, /checkRateLimit\(env, request, "user-search", 30, me\)/);
  assert.match(worker, /ESCAPE/);
});

test("first-use contact keys are TOFU-pinned but not auto-verified", () => {
  assert.doesNotMatch(app, /verifiedPeerPins\[peerUserId\]=peer\.identitySigningPublicKey/);
});

test("secure drop preemption only removes the requester's own pending uploads", () => {
  assert.match(secureDrop, /preemptPendingUploads\(env, declaredStoredBytes, now, session\.id\)/);
  assert.match(secureDrop, /priority=0 AND user_id=\? AND updated_at<=\?/);
});

test("push subscription cap is enforced atomically in the insert", () => {
  assert.match(webPush, /SELECT COUNT\(\*\) FROM web_push_subscriptions WHERE user_id=\? AND revoked_at IS NULL\) < 10/);
});

test("service worker validates notification URL origin after normalization", () => {
  assert.match(sw, /parsed\.origin === self\.location\.origin/);
});
