// Participant-set fingerprinting for Megolm outbound session invalidation.
//
// Pure functions only; no storage, no network. prepareRoom in crypto-v2.js
// pre-shares an unused outbound session with the current participants. If
// the participant set later changes (member removed or added), that
// pre-shared session must be discarded before the next shareRoomKey call,
// otherwise a removed member could already hold the key for the next
// message (or a new member could read a message prepared before they
// joined). crypto-v2.js stores only a SHA-256 hash of participantSetKey.

const USER_ID_PATTERN = /^[a-z0-9_]{3,32}$/;

// Canonical key for a participant set: self plus peers, deduplicated,
// lowercased, invalid ids dropped, sorted. Accepts a single peer userId
// (direct chat) or an array of member userIds (group), mirroring
// normalizeParticipants in crypto-v2.js.
export function participantSetKey(userId, participants) {
  const list = Array.isArray(participants) ? participants : [participants];
  const unique = new Set(
    list.map((value) => String(value || "").toLowerCase())
      .filter((id) => USER_ID_PATTERN.test(id))
  );
  const self = String(userId || "").toLowerCase();
  if (USER_ID_PATTERN.test(self)) unique.add(self);
  return [...unique].sort().join(",");
}

// True when the outbound session must be invalidated before sharing again:
// the set changed, or there is no recorded set yet (first sighting may
// still have a session pre-shared under an older membership).
export function membershipChanged(previousKey, currentKey) {
  return previousKey !== currentKey;
}
