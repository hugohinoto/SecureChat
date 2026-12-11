import { createHash, randomBytes, randomUUID } from "node:crypto";

export const CHRISTMAS_CAMPAIGN_START = Date.parse("2026-12-10T15:00:00.000Z");
export const CHRISTMAS_CAMPAIGN_END = Date.parse("2026-12-31T15:00:00.000Z");
export const CHRISTMAS_CAMPAIGN_REWARD = 100;
export const STAGING_MONTHLY_CREDITS = 100;

export function campaignMonthKey(now) {
  return new Date(now + 9 * 60 * 60 * 1000).toISOString().slice(0, 7);
}

export function splitCampaignSpend(christmasBalance, monthlyBalance, requested) {
  if (![christmasBalance, monthlyBalance, requested].every(Number.isSafeInteger) ||
      christmasBalance < 0 || monthlyBalance < 0 || requested < 1) {
    throw new RangeError("INVALID_CREDIT_AMOUNT");
  }
  if (christmasBalance + monthlyBalance < requested) {
    throw Object.assign(new Error("INSUFFICIENT_CREDITS"), { code: "INSUFFICIENT_CREDITS" });
  }
  const christmasUsed = Math.min(christmasBalance, requested);
  return { christmasUsed, monthlyUsed: requested - christmasUsed };
}

function json(response, status, body) {
  response.status(status).set("Cache-Control", "no-store").json(body);
}

function isCampaignActive(now) {
  return now >= CHRISTMAS_CAMPAIGN_START && now < CHRISTMAS_CAMPAIGN_END;
}

function hashInvite(code) {
  return createHash("sha256").update(code, "utf8").digest("hex");
}

export async function ensureStagingCreditAccount(client, userId, now) {
  const monthKey = campaignMonthKey(now);
  await client.query(
    `INSERT INTO secure_drop_credit_accounts
       (user_id, month_key, granted_credits, balance, updated_at)
     VALUES ($1, $2, $3, $3, $4)
     ON CONFLICT (user_id, month_key) DO NOTHING`,
    [userId, monthKey, STAGING_MONTHLY_CREDITS, now]
  );
  await client.query(
    `INSERT INTO secure_drop_credit_ledger
       (id, user_id, month_key, delta, reason, reference_id, created_at)
     VALUES ($1, $2, $3, $4, 'monthly_grant', $6, $5)
     ON CONFLICT (user_id, reason, reference_id) DO NOTHING`,
    [randomUUID(), userId, monthKey, STAGING_MONTHLY_CREDITS, now, 'monthly-grant:' + monthKey]
  );
  return monthKey;
}

export async function expireStagingChristmasCredits(client, userId, now) {
  const locked = await client.query(
    "SELECT month_key, christmas_balance, christmas_expires_at FROM secure_drop_credit_accounts WHERE user_id=$1 AND christmas_balance>0 AND christmas_expires_at IS NOT NULL AND christmas_expires_at<=$2 ORDER BY month_key FOR UPDATE",
    [userId, now]
  );
  let expiredTotal = 0;
  for (const account of locked.rows) {
    const expired = Number(account.christmas_balance);
    if (expired <= 0) continue;
    const updated = await client.query(
      "UPDATE secure_drop_credit_accounts SET christmas_balance=0, updated_at=$3 WHERE user_id=$1 AND month_key=$2 AND christmas_balance=$4",
      [userId, account.month_key, now, expired]
    );
    if (updated.rowCount !== 1) continue;
    await client.query(
      "INSERT INTO christmas_credit_ledger (id, user_id, delta, reason, reference_id, created_at) VALUES ($1, $2, $3, 'expiry', $4, $5) ON CONFLICT (user_id, reason, reference_id) DO NOTHING",
      [randomUUID(), userId, -expired, 'campaign-expiry:' + account.month_key, now]
    );
    expiredTotal += expired;
  }
  return expiredTotal;
}
export async function registerChristmasReferral(client, { inviteCode, inviteeUserId, now }) {
  if (typeof inviteCode !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(inviteCode)) {
    throw Object.assign(new Error("INVITATION_INVALID"), { code: "INVITATION_INVALID" });
  }
  if (!isCampaignActive(now)) {
    throw Object.assign(new Error("CAMPAIGN_NOT_ACTIVE"), { code: "CAMPAIGN_NOT_ACTIVE" });
  }
  const codeHash = hashInvite(inviteCode);
  const selected = await client.query(
    `SELECT created_by_user_id
       FROM registration_invites
      WHERE code_hash=$1 AND used_at IS NULL AND expires_at>$2
      FOR UPDATE`,
    [codeHash, now]
  );
  const inviterUserId = selected.rows[0]?.created_by_user_id;
  if (!inviterUserId || inviterUserId === inviteeUserId) {
    throw Object.assign(new Error("INVITATION_INVALID"), { code: "INVITATION_INVALID" });
  }
  const consumed = await client.query(
    `UPDATE registration_invites SET used_at=$2
      WHERE code_hash=$1 AND used_at IS NULL AND expires_at>$2`,
    [codeHash, now]
  );
  if (consumed.rowCount !== 1) {
    throw Object.assign(new Error("INVITATION_ALREADY_USED"), { code: "INVITATION_ALREADY_USED" });
  }
  await client.query(
    `INSERT INTO christmas_referrals
       (invitee_user_id, inviter_user_id, registration_invite_code_hash, referred_at)
     VALUES ($1, $2, $3, $4)`,
    [inviteeUserId, inviterUserId, codeHash, now]
  );
  const monthKey = await ensureStagingCreditAccount(client, inviterUserId, now);
  const countResult = await client.query(
    "SELECT COUNT(*)::int AS count FROM christmas_referrals WHERE inviter_user_id=$1",
    [inviterUserId]
  );
  const referralCount = Number(countResult.rows[0]?.count || 0);
  let awarded = false;
  if (referralCount >= 5) {
    const award = await client.query(
      `UPDATE secure_drop_credit_accounts
          SET christmas_granted_credits=$3,
              christmas_balance=$3,
              christmas_expires_at=$4,
              christmas_awarded_at=$5,
              updated_at=$5
        WHERE user_id=$1 AND month_key=$2 AND christmas_granted_credits=0
        RETURNING user_id`,
      [inviterUserId, monthKey, CHRISTMAS_CAMPAIGN_REWARD, CHRISTMAS_CAMPAIGN_END, now]
    );
    awarded = award.rowCount === 1;
    if (awarded) {
      await client.query(
        `INSERT INTO christmas_credit_ledger
           (id, user_id, delta, reason, reference_id, created_at)
         VALUES ($1, $2, $3, 'referral_award', 'five-referrals-2026', $4)
         ON CONFLICT (user_id, reason, reference_id) DO NOTHING`,
        [randomUUID(), inviterUserId, CHRISTMAS_CAMPAIGN_REWARD, now]
      );
    }
  }
  return { inviterUserId, referralCount, awarded };
}

export async function handleChristmasFairStagingApi(request, response, {
  pool, session, enabled = false, now = Date.now()
}) {
  if (!request.path.startsWith("/api/staging/christmas/")) return false;
  if (!enabled) {
    json(response, 404, { error: "NOT_FOUND" });
    return true;
  }
  if (!session?.id) {
    json(response, 401, { error: "AUTH_REQUIRED" });
    return true;
  }

  const path = request.path;
  if (path === "/api/staging/christmas/invites" && request.method === "POST") {
    if (!isCampaignActive(now)) {
      json(response, 410, { error: "CAMPAIGN_NOT_ACTIVE" });
      return true;
    }
    const code = randomBytes(32).toString("base64url");
    await pool.query(
      `INSERT INTO registration_invites
         (code_hash, created_by_user_id, created_at, expires_at)
       VALUES ($1, $2, $3, $4)`,
      [hashInvite(code), session.id, now, CHRISTMAS_CAMPAIGN_END]
    );
    json(response, 201, { invitationCode: code, expiresAt: CHRISTMAS_CAMPAIGN_END });
    return true;
  }

  if (path === "/api/staging/christmas/status" && request.method === "GET") {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const monthKey = await ensureStagingCreditAccount(client, session.id, now);
      await expireStagingChristmasCredits(client, session.id, now);
      const [accountResult, referralResult] = await Promise.all([
        client.query(
          `SELECT granted_credits, balance, christmas_granted_credits,
                  christmas_balance, christmas_expires_at, christmas_awarded_at
             FROM secure_drop_credit_accounts WHERE user_id=$1 AND month_key=$2`,
          [session.id, monthKey]
        ),
        client.query(
          "SELECT COUNT(*)::int AS count FROM christmas_referrals WHERE inviter_user_id=$1",
          [session.id]
        )
      ]);
      await client.query("COMMIT");
      const account = accountResult.rows[0];
      json(response, 200, {
        campaignActive: isCampaignActive(now),
        campaignStartsAt: CHRISTMAS_CAMPAIGN_START,
        campaignEndsAt: CHRISTMAS_CAMPAIGN_END,
        referralCount: Number(referralResult.rows[0]?.count || 0),
        referralTarget: 5,
        christmasGranted: Number(account.christmas_granted_credits) === CHRISTMAS_CAMPAIGN_REWARD,
        christmasGrantedCredits: Number(account.christmas_granted_credits),
        christmasBalance: Number(account.christmas_balance),
        christmasExpiresAt: account.christmas_expires_at === null ? null : Number(account.christmas_expires_at),
        monthlyBalance: Number(account.balance),
        monthlyGranted: Number(account.granted_credits)
      });
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      client.release();
    }
    return true;
  }

  if (path === "/api/staging/christmas/spend" && request.method === "POST") {
    const amount = Number(request.body?.credits);
    const operationType = request.body?.operationType;
    const requestId = request.body?.requestId;
    if (!Number.isSafeInteger(amount) || amount < 1 || amount > 1000 ||
        !["upload", "paid_download"].includes(operationType) ||
        typeof requestId !== "string" ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(requestId)) {
      json(response, 400, { error: "INVALID_CREDIT_OPERATION" });
      return true;
    }
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const monthKey = await ensureStagingCreditAccount(client, session.id, now);
      await expireStagingChristmasCredits(client, session.id, now);
      const locked = await client.query(
        `SELECT christmas_balance, balance
           FROM secure_drop_credit_accounts
          WHERE user_id=$1 AND month_key=$2
          FOR UPDATE`,
        [session.id, monthKey]
      );
      const prior = await client.query(
        "SELECT operation_type, requested_credits, christmas_used, monthly_used FROM staging_credit_operations WHERE request_id=$1 AND user_id=$2",
        [requestId, session.id]
      );
      if (prior.rowCount) {
        await client.query("COMMIT");
        json(response, 200, { replayed: true, ...prior.rows[0] });
        return true;
      }
      const account = locked.rows[0];
      const split = splitCampaignSpend(Number(account.christmas_balance), Number(account.balance), amount);
      await client.query(
        `UPDATE secure_drop_credit_accounts
            SET christmas_balance=christmas_balance-$3,
                balance=balance-$4, updated_at=$5
          WHERE user_id=$1 AND month_key=$2`,
        [session.id, monthKey, split.christmasUsed, split.monthlyUsed, now]
      );
      await client.query(
        `INSERT INTO staging_credit_operations
           (request_id, user_id, operation_type, requested_credits, christmas_used, monthly_used, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [requestId, session.id, operationType, amount, split.christmasUsed, split.monthlyUsed, now]
      );
      if (split.christmasUsed > 0) {
        await client.query(
          `INSERT INTO christmas_credit_ledger
             (id, user_id, delta, reason, reference_id, created_at)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [randomUUID(), session.id, -split.christmasUsed,
            operationType === "upload" ? "upload_debit" : "download_debit", requestId, now]
        );
      }
      if (split.monthlyUsed > 0) {
        await client.query(
          `INSERT INTO secure_drop_credit_ledger
             (id, user_id, month_key, delta, reason, reference_id, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          [randomUUID(), session.id, monthKey, -split.monthlyUsed,
            operationType === "upload" ? "upload_debit" : "download_debit", requestId, now]
        );
      }
      const remaining = await client.query(
        `SELECT christmas_balance, balance FROM secure_drop_credit_accounts
          WHERE user_id=$1 AND month_key=$2`,
        [session.id, monthKey]
      );
      await client.query("COMMIT");
      json(response, 200, {
        replayed: false,
        operationType,
        requestedCredits: amount,
        christmasUsed: split.christmasUsed,
        monthlyUsed: split.monthlyUsed,
        christmasBalance: Number(remaining.rows[0].christmas_balance),
        monthlyBalance: Number(remaining.rows[0].balance)
      });
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      if (error.code === "INSUFFICIENT_CREDITS") {
        json(response, 409, { error: error.code });
      } else {
        throw error;
      }
    } finally {
      client.release();
    }
    return true;
  }

  if (path === "/api/staging/christmas/expire" && request.method === "POST") {
    const simulatedNow = Date.parse(request.body?.at);
    if (!Number.isFinite(simulatedNow) || simulatedNow < CHRISTMAS_CAMPAIGN_END) {
      json(response, 400, { error: "EXPIRY_SIMULATION_TIME_INVALID" });
      return true;
    }
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await ensureStagingCreditAccount(client, session.id, simulatedNow - 1);
      const expired = await expireStagingChristmasCredits(client, session.id, simulatedNow);
      await client.query("COMMIT");
      json(response, 200, { expiredCredits: expired, expiredAt: simulatedNow });
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      client.release();
    }
    return true;
  }

  json(response, 404, { error: "NOT_FOUND" });
  return true;
}
