import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const crypto = readFileSync(new URL("../public/crypto-v2.js", import.meta.url), "utf8");
const settings = readFileSync(new URL("../public/settings.js", import.meta.url), "utf8");

test("Web binds device IDs to a device-held Ed25519 token", () => {
  assert.match(crypto, /deriveDeviceAuthToken/);
  assert.match(crypto, /signDeviceAuthToken/);
  assert.match(crypto, /DeviceKeyId\("ed25519:" \+ deviceId\)/);
  assert.match(crypto, /X-SecureChat-Device-Token/);
  assert.match(crypto, /registerDeviceAuthToken\(context\)/);
  assert.match(crypto, /device_auth_signature: context\.deviceAuthSignature/);
});

test("Web encrypts, registers the session, distributes its key, then sends the message", () => {
  const start = crypto.indexOf("export async function encryptConversationMessage");
  const end = crypto.indexOf("export async function decryptConversationMessage", start);
  const flow = crypto.slice(start, end);
  const share = flow.indexOf("context.machine.shareRoomKey");
  const encrypt = flow.indexOf("context.machine.encryptRoomEvent");
  const persist = flow.indexOf("putVaultRecord(ROOM_SESSION_STORE");
  const register = flow.indexOf('"/sessions"');
  const distribute = flow.indexOf("processOutgoingRequest(context, request, roomSession)");
  const send = flow.indexOf('"/messages"');
  assert.ok(start >= 0 && share >= 0 && encrypt > share && persist > encrypt &&
    register > persist && distribute > register && send > distribute);
  assert.match(flow, /expected_epoch: expectedEpoch/);
  assert.match(flow, /REVOCATION_EPOCH_STORE/);
  assert.match(flow, /discarded: true, reason: "stale-revocation-epoch"/);
  assert.match(flow, /markAllTrackedUsersAsDirty/);
});

test("Web persists room-key metadata and recovers interrupted outgoing requests", () => {
  assert.match(crypto, /PENDING_ROOM_SHARE_STORE/);
  assert.match(crypto, /async function recoverPendingRoomKeyShares\(context\)/);
  assert.match(crypto, /missing-room-session-metadata/);
  assert.match(crypto, /stale-revocation-epoch/);
  assert.match(crypto, /await recoverPendingRoomKeyShares\(context\)/);
  assert.match(crypto, /to_device_purpose: toDevicePurpose/);
});

test("Web revocation immediately syncs the initiating device when a full crypto context is active", () => {
  const revokeStart = crypto.indexOf("export async function revokeCryptoDevice");
  const post = crypto.indexOf('await api("/api/crypto/devices/"', revokeStart);
  const sync = crypto.indexOf("await syncCryptoV2(userId)", post);
  assert.ok(revokeStart >= 0 && post > revokeStart && sync > post);
  assert.match(crypto.slice(revokeStart, sync), /if \(!context\.authOnly\)/);
});

test("Web applies current epochs and invalidates local sessions before ACKing legacy events", () => {
  const syncStart = crypto.indexOf("export async function syncCryptoV2");
  const epochLoop = crypto.indexOf("for (const item of data.revocation_epochs || [])", syncStart);
  const invalidate = crypto.indexOf("await context.machine.invalidateGroupSession(room)", epochLoop);
  const ack = crypto.indexOf('await api("/api/crypto/sync/ack"', syncStart);
  assert.ok(syncStart >= 0 && epochLoop > syncStart && invalidate > epochLoop && ack > invalidate);
  assert.match(crypto, /CRYPTO_REVOCATION_EPOCH_ROLLBACK/);
  assert.match(crypto, /processedEventIds\.push\(item\.id\)/);
  assert.match(crypto, /const eventIds = processedEventIds/);
});

test("Web rejects untagged encrypted to-device requests and tags Olm setup separately", () => {
  assert.match(crypto, /CRYPTO_ROOM_SESSION_METADATA_MISSING/);
  assert.match(crypto, /processOutgoingRequest\(context, missing, null, "olm-session"\)/);
  assert.match(crypto, /to_device_purpose: toDevicePurpose/);
});

test("Web settings exposes approval for pending devices and no longer offers notification replay", () => {
  assert.match(settings, /approvalRequired/);
  assert.match(settings, /deviceAuthRegistered/);
  assert.match(settings, /initializeDeviceAuthContext/);
  assert.match(settings, /approveCryptoDevice/);
  assert.match(settings, /revokeCryptoDevice/);
  assert.match(settings, /securechat-crypto-revocation/);
  assert.match(crypto, /revocationChannel\.addEventListener/);
  assert.doesNotMatch(settings, /失効通知を再送/);
});

test("settings reads the existing latest crypto vault without requesting an IndexedDB downgrade", () => {
  assert.match(settings, /indexedDB\.open\("securechat-crypto-v2-vault"\)/);
  assert.doesNotMatch(settings, /indexedDB\.open\("securechat-crypto-v2-vault",\s*1\)/);
});

test("Web performs fresh-login recovery for a pending device after key upload", () => {
  assert.match(crypto, /async function recoverDeviceApproval\(context\)/);
  assert.match(crypto, /\/api\/crypto\/devices\/recovery-approve/);
  const init = crypto.indexOf("export async function initializeCryptoV2");
  const flush = crypto.indexOf("await flushOutgoing(context)", init);
  const register = crypto.indexOf("await registerDeviceAuthToken(context)", flush);
  const recover = crypto.indexOf("await recoverDeviceApproval(context)", register);
  assert.ok(init >= 0 && flush > init && register > flush && recover > register);
});


test("Web persists each monotonic revocation epoch before processing inbox events or ACK", () => {
  const syncStart = crypto.indexOf("export async function syncCryptoV2");
  const epochLoop = crypto.indexOf("for (const item of data.revocation_epochs || [])", syncStart);
  const rollback = crypto.indexOf("CRYPTO_REVOCATION_EPOCH_ROLLBACK", epochLoop);
  const epochPersist = crypto.indexOf("await putVaultRecord(REVOCATION_EPOCH_STORE", epochLoop);
  const eventProcessing = crypto.indexOf("for (const item of data.events || [])", epochPersist);
  const receive = crypto.indexOf("await context.machine.receiveSyncChanges(", eventProcessing);
  const ack = crypto.indexOf('await api("/api/crypto/sync/ack"', receive);
  assert.ok(syncStart >= 0 && epochLoop > syncStart);
  assert.ok(rollback > epochLoop && epochPersist > rollback);
  assert.ok(eventProcessing > epochPersist && receive > eventProcessing && ack > receive,
    "epoch invalidation and durable epoch persistence must complete before inbox processing and ACK");
  assert.match(crypto.slice(epochLoop, epochPersist), /await context\.machine\.invalidateGroupSession\(room\)/);
  assert.match(crypto.slice(epochPersist, eventProcessing), /epochsChanged\) await context\.machine\.markAllTrackedUsersAsDirty\(\)/);
});

test("Web ACKs only consumed inbox IDs and does not ACK when epoch validation fails", () => {
  const syncStart = crypto.indexOf("export async function syncCryptoV2");
  const syncEnd = crypto.indexOf("export async function", syncStart + 30);
  const flow = crypto.slice(syncStart, syncEnd);
  const validateEpoch = flow.indexOf("CRYPTO_REVOCATION_EPOCH_INVALID");
  const rollback = flow.indexOf("CRYPTO_REVOCATION_EPOCH_ROLLBACK");
  const ack = flow.indexOf('await api("/api/crypto/sync/ack"');
  assert.ok(validateEpoch >= 0 && rollback > validateEpoch && ack > rollback);
  assert.match(flow, /const processedEventIds = \[\]/);
  assert.match(flow, /processedEventIds\.push\(item\.id\)/);
  assert.match(flow, /const eventIds = processedEventIds/);
  assert.doesNotMatch(flow, /eventIds:\s*\(data\.events\s*\|\|\s*\[\]\)\.map/);
});


test("cross-tab revocation notifications trigger authoritative epoch synchronization", () => {
  assert.match(crypto,/new BroadcastChannel\("securechat-crypto-revocation"\)/);
  assert.match(crypto,/event\.data\?\.type!=="device-revoked"/);
  assert.match(crypto,/void syncCryptoV2\(userId\)\.catch/);
  assert.match(crypto,/for \(const item of data\.revocation_epochs \|\| \[\]\)/);
  assert.match(crypto,/CRYPTO_REVOCATION_EPOCH_ROLLBACK/);
});
