import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { participantSetKey, membershipChanged } from "../public/room-membership.js";

const cryptoV2 = await readFile(new URL("../public/crypto-v2.js", import.meta.url), "utf8");
const app = await readFile(new URL("../public/app.js", import.meta.url), "utf8");

test("participantSetKey canonicalizes order, case, duplicates and self", () => {
  assert.equal(participantSetKey("alice", ["bob", "carol"]), "alice,bob,carol");
  assert.equal(participantSetKey("alice", ["Carol", "BOB", "bob", "alice"]), "alice,bob,carol");
  assert.equal(participantSetKey("alice", "bob"), "alice,bob");
  assert.equal(participantSetKey("alice", ["bob", "not a user!", "", null]), "alice,bob");
});

test("membershipChanged detects removal, addition and first sighting", () => {
  const before = participantSetKey("alice", ["bob", "carol"]);
  assert.equal(membershipChanged(before, participantSetKey("alice", ["bob"])), true, "member removed");
  assert.equal(membershipChanged(before, participantSetKey("alice", ["bob", "carol", "dave"])), true, "member added");
  assert.equal(membershipChanged(before, participantSetKey("alice", ["carol", "bob"])), false, "same set, different order");
  assert.equal(membershipChanged(null, before), true, "first sighting invalidates any pre-shared session");
});

test("prepareRoom invalidates the outbound session before sharing on membership change", () => {
  const prepareRoom = cryptoV2.slice(cryptoV2.indexOf("async function prepareRoom"));
  const invalidateAt = prepareRoom.indexOf("machine.invalidateGroupSession");
  const shareAt = prepareRoom.indexOf("machine.shareRoomKey");
  assert.ok(invalidateAt !== -1 && shareAt !== -1 && invalidateAt < shareAt,
    "invalidateGroupSession must run before shareRoomKey in prepareRoom");
  assert.match(prepareRoom, /membershipChanged\(storedMembershipKey\(membershipStorageKey\), membershipKey\)/);
  // Only a hash of the participant set is persisted, not the member list.
  assert.match(prepareRoom, /crypto\.subtle\.digest\(\s*"SHA-256",\s*new TextEncoder\(\)\.encode\(participantSetKey\(context\.userId, participants\)\)/);
});

test("SAS trust button requires explicit all-emoji confirmation (digits are auxiliary)", () => {
  assert.match(app, /絵文字10個すべてが同じ順番で表示されているか読み合わせてください。数字は補助であり、数字だけの一致では不十分です。/);
  assert.match(app, /絵文字10個すべてが一致したことを確認しました（数字だけでは不十分です）/);
  assert.match(app, /match\.disabled = true;\s*\n\s*emojiConfirm\.addEventListener\("change", \(\) => \{ match\.disabled = !emojiConfirm\.checked; \}\);/);
});
