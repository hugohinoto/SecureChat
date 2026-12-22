export async function runAutomaticCryptoKeyExchange({
  userId,
  contacts = [],
  conversations = [],
  crypto,
  isPeerTrusted,
  onError = () => {}
}) {
  if (typeof userId !== "string" || !userId ||
      !crypto || typeof crypto.syncCryptoV2 !== "function" ||
      typeof crypto.getConversationCryptoMode !== "function" ||
      typeof crypto.approveAndPrepareConversation !== "function" ||
      typeof crypto.maintainPeerSessions !== "function" ||
      typeof isPeerTrusted !== "function") {
    throw new TypeError("CRYPTO_AUTOMATION_ARGUMENTS_INVALID");
  }

  // Process inbound Olm events and replenish this device's signed one-time keys
  // even when no conversation is currently open. The sync response carries the
  // remaining one-time-key count, so the SDK uploads replacements here; this
  // is the automatic OTK replenishment path.
  await crypto.syncCryptoV2(userId);

  const contactIds = new Set(
    contacts.map(contact => String(contact?.userId || contact?.user_id || "").toLowerCase()).filter(Boolean)
  );
  const results = [];
  const seenConversations = new Set();

  for (const conversation of conversations) {
    const conversationId = String(conversation?.id || "");
    const isGroup = conversation?.kind === "group";
    // Direct: the single peer. Group: active member userIds supplied by the
    // caller (invited/left members are never key-distribution targets).
    const participants = isGroup
      ? [...new Set((conversation.participantUserIds || [])
          .map(value => String(value || "").toLowerCase())
          .filter(value => value && value !== userId.toLowerCase()))]
      : [String(conversation?.peer_user_id || conversation?.peerUserId || "").toLowerCase()].filter(Boolean);
    const peerUserId = participants[0] || "";
    if (!conversationId || !participants.length || seenConversations.has(conversationId)) continue;
    // Direct chats require a mutual contact. Group members were invited by a
    // mutual contact of the owner, but every member still needs local SAS/QR
    // verification below before any key exchange happens.
    if (!isGroup && !contactIds.has(peerUserId)) continue;
    if (isGroup && conversation.my_state && conversation.my_state !== "active") continue;
    seenConversations.add(conversationId);

    try {
      // Trust is local-device scoped. A failed or missing identity check must
      // never be turned into an automatic approval.
      const unverified = [];
      for (const participant of participants) {
        if (!await isPeerTrusted(participant)) unverified.push(participant);
      }
      if (unverified.length) {
        results.push({
          conversationId, peerUserId, participants, unverified,
          status: "identity-unverified", mode: null
        });
        continue;
      }

      let mode = await crypto.getConversationCryptoMode(userId, conversationId);
      if (!isGroup && Number(mode?.protocolVersion || 1) !== 2 && mode?.approvedByMe !== true) {
        mode = await crypto.approveAndPrepareConversation(userId, conversationId, peerUserId);
      }

      // Queries participant devices and creates missing Olm sessions. Room keys
      // are distributed by the existing per-message encryption path, so this
      // maintenance pass does not create unused Megolm sessions.
      await crypto.maintainPeerSessions(userId, participants);
      mode = await crypto.getConversationCryptoMode(userId, conversationId);

      results.push({
        conversationId,
        peerUserId,
        participants,
        status: Number(mode?.protocolVersion || 1) === 2 ? "v2-ready" : "waiting-for-peer",
        mode
      });
    } catch (error) {
      try { onError(error, conversation); } catch {}
      results.push({ conversationId, peerUserId, participants, status: "error", mode: null, error });
    }
  }

  return results;
}
