import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const app = await readFile(new URL("../public/app.js", import.meta.url), "utf8");
const i18n = await readFile(new URL("../public/i18n.js", import.meta.url), "utf8");
const index = await readFile(new URL("../public/index.html", import.meta.url), "utf8");

test("contacts show verified/unverified badge and verify button only when unverified", () => {
  assert.match(app, /verify\.verifiedBadge/);
  assert.match(app, /verify\.unverifiedBadge/);
  assert.match(app, /if\(!isVerified\)\{[\s\S]*?showSasVerification\(c\.userId\)/);
  assert.match(app, /verifiedPins\[c\.userId\]===peer\.identitySigningPublicKey/);
});

test("invitation acceptance is detected by polling and opens the dialog", () => {
  assert.match(app, /pollContactInvitations/);
  assert.match(app, /invitationPollTick % 10 === 0/);
  assert.match(app, /knownContacts\.some\(c=>c\.userId===userId\)/);
  assert.match(app, /verify\.invitationAccepted/);
});

test("acceptance prompt never auto-trusts: pinning stays manual", () => {
  const poll = app.slice(app.indexOf("async function pollContactInvitations"),
    app.indexOf("function renderInvitations"));
  assert.doesNotMatch(poll, /pinVerifiedPeer|verifiedPeerPins\s*=/);
  assert.match(app, /emojiConfirm\.checked/);
});

test("verify strings exist in all locales and asset versions are bumped", () => {
  for (const key of ["verify.verifiedBadge", "verify.unverifiedBadge", "verify.invitationAccepted"]) {
    assert.equal(i18n.split(`"${key}"`).length - 1, 5, key);
  }
  assert.match(index, /app\.js\?v=20261225-verify2/);
  assert.match(index, /styles\.css\?v=20261225-verify2/);
  assert.match(app, /i18n\.js\?v=20261225-verify2/);
});
