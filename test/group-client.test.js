import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { encodeQrMatrix } from "../public/qr.js";
import { buildVerifyQrPayload, parseVerifyQrPayload } from "../public/sas.js";

const app = await readFile(new URL("../public/app.js", import.meta.url), "utf8");
const cryptoV2 = await readFile(new URL("../public/crypto-v2.js", import.meta.url), "utf8");
const indexHtml = await readFile(new URL("../public/index.html", import.meta.url), "utf8");

test("QR encoder produces a structurally valid matrix for the verify payload", () => {
  const payload = buildVerifyQrPayload("hugo_01", "0123456789abcdef".repeat(4));
  assert.deepEqual(parseVerifyQrPayload(payload),
    { userId: "hugo_01", fingerprint: "0123456789abcdef".repeat(4) });
  const matrix = encodeQrMatrix(payload);
  const size = matrix.length;
  assert.equal((size - 17) % 4, 0);
  // Finder pattern top-left and timing pattern.
  assert.deepEqual(matrix[0].slice(0, 7), [true, true, true, true, true, true, true]);
  assert.deepEqual(matrix[6].slice(8, 14), [true, false, true, false, true, false]);
  // Dark module.
  assert.equal(matrix[size - 8][8], true);
  assert.throws(() => encodeQrMatrix("x".repeat(300)), /QR_PAYLOAD_TOO_LARGE/);
});

test("crypto-v2 participants generalize to a list with direct as length-2 path", () => {
  assert.match(cryptoV2, /function normalizeParticipants\(context, participants\)/);
  assert.match(cryptoV2, /normalizeParticipants\(context, participants\)\.map\(userId => new UserId\(matrixUserId\(userId\)\)\)/);
  assert.match(cryptoV2, /export async function encryptConversationMessage\(userId, conversationId, participants, text\)/);
  assert.match(cryptoV2, /export async function maintainPeerSessions\(userId, participants\)/);
});

test("group sending is v2-only and blocked while a member is unverified", () => {
  assert.match(app, /activeConversation\.kind==="group"/);
  assert.match(app, /GROUP_MEMBER_UNVERIFIED/);
  assert.match(app, /activeGroupParticipantIds\(\)/);
  // No v1 fallback inside the group branch.
  const groupBranch = app.slice(app.indexOf('if(activeConversation.kind==="group") {'),
    app.indexOf("} else if(cryptoV2Required) {"));
  assert.doesNotMatch(groupBranch, /deriveKey|encryptText/);
});

test("SAS verification pins only after explicit match; no TOFU auto-verify", () => {
  assert.match(app, /async function showSasVerification/);
  assert.match(app, /deriveSas\(currentUser\.userId, identitySigningPublicKey/);
  assert.match(app, /一致した（信頼する）/);
  assert.match(app, /return verifiedPeerPins\[peerUserId\] === peer\.identitySigningPublicKey;/);
  assert.doesNotMatch(app, /verifiedPeerPins\[peerUserId\] = peer\.identitySigningPublicKey;\s*\n\s*changed = true/);
});

test("group UI is present and title visibility is disclosed", () => {
  assert.match(indexHtml, /id="group-create-button"/);
  assert.match(indexHtml, /id="group-panel"/);
  assert.match(indexHtml, /サーバーに見えます/);
  assert.match(app, /\/api\/conversations\/group/);
  assert.match(app, /\/accept/);
  assert.match(app, /senderLabel/);
});

// CI trigger after retargeting the stacked PR base to main.
