export const CHRISTMAS_CAMPAIGN_START = Date.parse("2026-12-10T15:00:00.000Z");
// Registration window ends 2026-12-26 23:59 JST (exclusive bound below);
// awarded credits remain valid until 2027-01-01 00:00 JST.
export const CHRISTMAS_REGISTRATION_END = Date.parse("2026-12-26T15:00:00.000Z");
export const CHRISTMAS_CREDIT_EXPIRES_AT = Date.parse("2026-12-31T15:00:00.000Z");

/**
 * Return the campaign-only statements that follow successful registration
 * invite consumption and user insertion. Call these in the same D1 batch as
 * those core registration statements to keep attribution and rewards atomic.
 */
export function createChristmasCampaignRegistrationStatements(DB, { inviteHash, userUuid, now, claim }) {
  return [
    DB.prepare(
      "INSERT INTO christmas_referrals (invitee_user_id, inviter_user_id, registration_invite_id, registered_at) " +
      "SELECT ?, created_by_user_id, id, ? FROM registration_invites WHERE code_hash=? AND used_at=? " +
      "AND created_by_user_id<>? AND created_at>=? AND created_at<? AND ?>=? AND ?<? " +
      "AND EXISTS (SELECT 1 FROM users WHERE id=?)"
    ).bind(userUuid, now, inviteHash, claim, userUuid,
      CHRISTMAS_CAMPAIGN_START, CHRISTMAS_REGISTRATION_END, now,
      CHRISTMAS_CAMPAIGN_START, now, CHRISTMAS_REGISTRATION_END, userUuid),
    DB.prepare(
      "INSERT OR IGNORE INTO secure_drop_credit_accounts (user_id, month_key, granted_credits, balance, updated_at) " +
      "SELECT created_by_user_id, strftime('%Y-%m', ? / 1000, 'unixepoch'), 100, 100, ? " +
      "FROM registration_invites WHERE code_hash=? AND used_at=? AND created_by_user_id<>? " +
      "AND created_at>=? AND created_at<? AND ?>=? AND ?<? " +
      "AND EXISTS (SELECT 1 FROM users WHERE id=?)"
    ).bind(now, now, inviteHash, claim, userUuid,
      CHRISTMAS_CAMPAIGN_START, CHRISTMAS_REGISTRATION_END, now,
      CHRISTMAS_CAMPAIGN_START, now, CHRISTMAS_REGISTRATION_END, userUuid),
    DB.prepare(
      "INSERT OR IGNORE INTO secure_drop_credit_ledger (id, user_id, month_key, delta, reason, reference_id, created_at) " +
      "SELECT 'grant:' || strftime('%Y-%m', ? / 1000, 'unixepoch') || ':' || created_by_user_id, " +
      "created_by_user_id, strftime('%Y-%m', ? / 1000, 'unixepoch'), 100, 'monthly_grant', 'monthly-grant', ? " +
      "FROM registration_invites WHERE code_hash=? AND used_at=? AND created_by_user_id<>? " +
      "AND created_at>=? AND created_at<? AND ?>=? AND ?<? " +
      "AND EXISTS (SELECT 1 FROM users WHERE id=?)"
    ).bind(now, now, now, inviteHash, claim, userUuid,
      CHRISTMAS_CAMPAIGN_START, CHRISTMAS_REGISTRATION_END, now,
      CHRISTMAS_CAMPAIGN_START, now, CHRISTMAS_REGISTRATION_END, userUuid),
    DB.prepare(
      "UPDATE secure_drop_credit_accounts SET christmas_granted_credits=100, christmas_balance=100, " +
      "christmas_expires_at=?, christmas_awarded_at=?, updated_at=? " +
      "WHERE user_id=(SELECT created_by_user_id FROM registration_invites WHERE code_hash=? AND used_at=?) " +
      "AND christmas_granted_credits=0 AND ?>=? AND ?<? " +
      "AND (SELECT COUNT(*) FROM christmas_referrals WHERE inviter_user_id=(" +
      "SELECT created_by_user_id FROM registration_invites WHERE code_hash=? AND used_at=?))>=5 " +
      "AND EXISTS (SELECT 1 FROM registration_invites WHERE code_hash=? AND used_at=? AND created_at>=? AND created_at<?)"
    ).bind(CHRISTMAS_CREDIT_EXPIRES_AT, now, now, inviteHash, claim,
      now, CHRISTMAS_CAMPAIGN_START, now, CHRISTMAS_REGISTRATION_END,
      inviteHash, claim, inviteHash, claim, CHRISTMAS_CAMPAIGN_START, CHRISTMAS_REGISTRATION_END),
    DB.prepare(
      "INSERT OR IGNORE INTO christmas_credit_ledger (id, user_id, delta, reason, reference_id, created_at) " +
      "SELECT 'award:' || user_id, user_id, 100, 'christmas_award', 'christmas-fair-2026', ? " +
      "FROM secure_drop_credit_accounts WHERE user_id=(SELECT created_by_user_id FROM registration_invites WHERE code_hash=? AND used_at=?) " +
      "AND christmas_granted_credits=100 AND christmas_awarded_at=?"
    ).bind(now, inviteHash, claim, now)
  ];
}
