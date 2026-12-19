const MAX_ORIGINAL_BYTES = 25_000_000;
const MAX_STORED_BYTES = 26_000_000;
const D1_STORAGE_CAPACITY_BYTES = 2_500_000_000;
const D1_STORAGE_SOFT_LIMIT_BYTES = Math.floor(D1_STORAGE_CAPACITY_BYTES * 0.9);
const D1_CHUNK_SIZE_BYTES = 512 * 1024;
const PRIORITY_CREDIT_MULTIPLIER = 5;
const MONTHLY_CREDITS = 100;
const DOWNLOAD_LIMIT = 3;
const DOWNLOAD_REQUEST_RETRY_WINDOW_MS = 5 * 60 * 1000;
const TRANSFER_TTL_MS = 7 * 24 * 60 * 60 * 1000;
// Give slow/temporary uploads a wide lease window before stale reservations can be reclaimed.
const PENDING_GRACE_MS = 30 * 60 * 1000;
const JST_OFFSET_MS = 9 * 60 * 60 * 1000;
const CLEANUP_PAGE_SIZE = 1000;
const CLEANUP_MAX_PAGES_PER_RUN = 10;
const CLEANUP_BATCH_SIZE = 100;
const encoder = new TextEncoder();
const ENVELOPE_ALGORITHM = "ECDH-P256-HKDF-SHA256-AES-GCM-256";
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const USER_ID_PATTERN = /^[a-z0-9_]{3,32}$/;

function json(data, status = 200, headers = {}) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      "Pragma": "no-cache",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      ...headers
    }
  });
}

export function secureDropMonthKey(now) {
  return new Date(now + JST_OFFSET_MS).toISOString().slice(0, 7);
}

export function secureDropNextMonthStart(now) {
  const jst = new Date(now + JST_OFFSET_MS);
  return Date.UTC(jst.getUTCFullYear(), jst.getUTCMonth() + 1, 1) - JST_OFFSET_MS;
}

/**
 * Download-count semantics (migration 0013 + 0019):
 * `download_count` counts only the free downloads and is capped at
 * DOWNLOAD_LIMIT, which keeps it inside the 0013 CHECK
 * (download_count BETWEEN 0 AND 3). Downloads beyond the free limit are
 * counted in `paid_download_count`. The total number of downloads is
 * therefore capped-download_count + paid_download_count; adding the raw
 * columns double-counts paid downloads on any legacy row whose
 * download_count already exceeds the limit.
 */
export function secureDropDownloadTotal(downloadCount, paidDownloadCount) {
  return Math.min(Math.max(0, Number(downloadCount || 0)), DOWNLOAD_LIMIT) +
    Math.max(0, Number(paidDownloadCount || 0));
}

export function secureDropCreditsForBytes(bytes, multiplier = 1) {
  if (!Number.isSafeInteger(bytes) || bytes < 1 || bytes > MAX_STORED_BYTES ||
      (multiplier !== 1 && multiplier !== PRIORITY_CREDIT_MULTIPLIER)) {
    throw new RangeError("INVALID_STORED_SIZE");
  }
  return Math.max(1, Math.ceil(bytes / 1_000_000)) * multiplier;
}

function decodeBase64(value) {
  if (typeof value !== "string" ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error("INVALID_BASE64");
  }
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

function decodeBase64Url(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{1,4096}$/.test(value)) {
    throw new Error("INVALID_BASE64URL");
  }
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  return Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
}
function secureDropSenderSignatureMessage(envelope) {
  const signedFields = {
    version: envelope.version,
    algorithm: envelope.algorithm,
    recipientKeyFingerprint: envelope.recipientKeyFingerprint,
    ephemeralPublicKey: envelope.ephemeralPublicKey,
    salt: envelope.salt,
    iv: envelope.iv,
    wrappedFileKey: envelope.wrappedFileKey,
    fileIv: envelope.fileIv,
    senderUserId: envelope.senderUserId,
    senderSigningPublicKey: envelope.senderSigningPublicKey,
    ciphertextSha256: envelope.ciphertextSha256
  };
  return encoder.encode(
    "SecureChat SecureDrop sender signature v1\n" +
    envelope.senderUserId + "\n" + JSON.stringify(signedFields)
  );
}

export async function verifySecureDropKeyEnvelopeSignature(envelope) {
  try {
    const publicKey = await crypto.subtle.importKey(
      "raw",
      decodeBase64(envelope.senderSigningPublicKey),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      decodeBase64(envelope.senderSignature),
      secureDropSenderSignatureMessage(envelope)
    );
  } catch {
    return false;
  }
}

async function digest(value) {
  const hash = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(hash)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function validateSecureDropKeyEnvelope(envelope, recipientKeyFingerprint, senderUserId = null, senderSigningPublicKey = null) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope) ||
      envelope.version !== 1 ||
      envelope.algorithm !== ENVELOPE_ALGORITHM ||
      typeof recipientKeyFingerprint !== "string" ||
      !/^[a-f0-9]{64}$/.test(recipientKeyFingerprint) ||
      envelope.recipientKeyFingerprint !== recipientKeyFingerprint ||
      (senderUserId !== null && envelope.senderUserId !== senderUserId) ||
      (senderSigningPublicKey !== null && envelope.senderSigningPublicKey !== senderSigningPublicKey)) return false;
  try {
    const ephemeral = decodeBase64(envelope.ephemeralPublicKey);
    const salt = decodeBase64(envelope.salt);
    const iv = decodeBase64(envelope.iv);
    const wrappedKey = decodeBase64(envelope.wrappedFileKey);
    const fileIv = decodeBase64(envelope.fileIv);
    const senderPublicKey = decodeBase64(envelope.senderSigningPublicKey);
    const senderSignature = decodeBase64(envelope.senderSignature);
    return ephemeral.length === 65 && ephemeral[0] === 4 &&
      salt.length === 16 && iv.length === 12 && wrappedKey.length === 48 && fileIv.length === 12 &&
      senderPublicKey.length === 65 && senderPublicKey[0] === 4 && senderSignature.length === 64 &&
      USER_ID_PATTERN.test(envelope.senderUserId) && /^[a-f0-9]{64}$/.test(envelope.ciphertextSha256);
  } catch {
    return false;
  }
}

export function createMeteredBody(body, maxBytes) {
  const state = { bytes: 0, finished: false };
  const stream = body.pipeThrough(new TransformStream({
    transform(chunk, controller) {
      if (!(chunk instanceof Uint8Array)) throw new TypeError("INVALID_UPLOAD_CHUNK");
      state.bytes += chunk.byteLength;
      if (state.bytes > maxBytes) throw new RangeError("STORED_SIZE_LIMIT_EXCEEDED");
      controller.enqueue(chunk);
    },
    flush() {
      state.finished = true;
    }
  }));
  return { stream, state };
}

const CHRISTMAS_CAMPAIGN_START = Date.parse("2026-12-10T15:00:00.000Z");
const CHRISTMAS_REGISTRATION_END = Date.parse("2026-12-26T15:00:00.000Z");
const CHRISTMAS_CREDIT_EXPIRES_AT = Date.parse("2026-12-31T15:00:00.000Z");

async function expireChristmasCredits(env, now) {
  await env.DB.batch([
    env.DB.prepare(
      "INSERT OR IGNORE INTO christmas_credit_ledger (id, user_id, delta, reason, reference_id, created_at) SELECT 'expire:' || user_id || ':' || month_key, user_id, -christmas_balance, 'christmas_expire', month_key, ? FROM secure_drop_credit_accounts WHERE christmas_balance>0 AND christmas_expires_at IS NOT NULL AND christmas_expires_at<=?"
    ).bind(now, now),
    env.DB.prepare(
      "UPDATE secure_drop_credit_accounts SET christmas_balance=0, updated_at=? WHERE christmas_balance>0 AND christmas_expires_at IS NOT NULL AND christmas_expires_at<=?"
    ).bind(now, now)
  ]);
}

async function ensureMonthlyAccount(env, userId, month, now) {
  await expireChristmasCredits(env, now);
  await env.DB.batch([
    env.DB.prepare(
      "INSERT OR IGNORE INTO secure_drop_credit_accounts (user_id, month_key, granted_credits, balance, updated_at) VALUES (?, ?, ?, ?, ?)"
    ).bind(userId, month, MONTHLY_CREDITS, MONTHLY_CREDITS, now),
    env.DB.prepare(
      "INSERT OR IGNORE INTO secure_drop_credit_ledger (id, user_id, month_key, delta, reason, reference_id, created_at) VALUES (?, ?, ?, ?, 'monthly_grant', 'monthly-grant', ?)"
    ).bind("grant:" + month + ":" + userId, userId, month, MONTHLY_CREDITS, now)
  ]);
  return env.DB.prepare(
    "SELECT granted_credits, balance, updated_at, christmas_granted_credits, christmas_balance, christmas_expires_at, christmas_awarded_at FROM secure_drop_credit_accounts WHERE user_id=? AND month_key=?"
  ).bind(userId, month).first();
}

/**
 * The single upload-refund path (abandon, preempt, stale cleanup and the
 * R2 deletion job all funnel through here).
 *
 * The Christmas/monthly split is restored from the two debit ledgers,
 * never from a caller-supplied total: callers that only knew the monthly
 * debit used to lose the Christmas portion entirely (Christmas-only
 * debits refunded nothing) or convert it into monthly balance. The
 * `credits` parameter is kept only for signature compatibility and is
 * not trusted; pass null when the caller does not know the total.
 *
 * Expired Christmas value is never refunded and never converted into
 * monthly balance. Amounts already refunded (including legacy partial
 * refunds recorded under a different refund id) are subtracted, so a
 * retry tops up only the remainder and concurrent retries cannot
 * double-pay: each balance update is gated on its ledger write having
 * changed exactly one row, and a top-up update is gated on the refund
 * row still holding the amount that was read.
 */
export async function refundCredits(env, userId, month, credits, transferId, now) {
  void credits;
  if (month !== secureDropMonthKey(now)) return { christmas: 0, monthly: 0 };
  const [account, holidayRows, regularRows] = await Promise.all([
    env.DB.prepare(
      "SELECT christmas_expires_at FROM secure_drop_credit_accounts WHERE user_id=? AND month_key=?"
    ).bind(userId, month).first(),
    env.DB.prepare(
      "SELECT id, delta, reason FROM christmas_credit_ledger WHERE user_id=? AND reference_id=? AND reason IN ('christmas_upload_debit', 'christmas_refund')"
    ).bind(userId, transferId).all(),
    env.DB.prepare(
      "SELECT id, delta, reason FROM secure_drop_credit_ledger WHERE user_id=? AND month_key=? AND reference_id=? AND reason IN ('upload_debit', 'upload_refund')"
    ).bind(userId, month, transferId).all()
  ]);
  const summarize = (rows, debitReason, refundReason) => {
    let debit = 0;
    let refunded = 0;
    let refundRow = null;
    for (const row of rows.results || []) {
      if (row.reason === debitReason) debit += Math.max(0, -Number(row.delta || 0));
      if (row.reason === refundReason) {
        refunded += Math.max(0, Number(row.delta || 0));
        if (!refundRow || row.id === "refund:" + transferId) refundRow = row;
      }
    }
    return { debit, refunded, refundRow };
  };
  if (!account) return { christmas: 0, monthly: 0 };
  const holiday = summarize(holidayRows, "christmas_upload_debit", "christmas_refund");
  const regular = summarize(regularRows, "upload_debit", "upload_refund");
  // Never refund more in total than was debited in total, even if a
  // legacy path already over-refunded one side (e.g. converted the
  // Christmas portion into monthly balance).
  let refundable = Math.max(0,
    holiday.debit + regular.debit - holiday.refunded - regular.refunded);
  const holidayRefund = now < CHRISTMAS_CREDIT_EXPIRES_AT &&
      Number(account?.christmas_expires_at || 0) > now
    ? Math.min(refundable, Math.max(0, holiday.debit - holiday.refunded))
    : 0;
  refundable -= holidayRefund;
  const regularRefund = Math.min(refundable, Math.max(0, regular.debit - regular.refunded));

  const statements = [];
  if (holidayRefund > 0) {
    if (holiday.refundRow) {
      statements.push(env.DB.prepare(
        "UPDATE christmas_credit_ledger SET delta=delta+? WHERE id=? AND delta=? AND EXISTS (SELECT 1 FROM secure_drop_credit_accounts WHERE user_id=? AND month_key=? AND christmas_expires_at>?)"
      ).bind(holidayRefund, holiday.refundRow.id, Number(holiday.refundRow.delta), userId, month, now));
    } else {
      statements.push(env.DB.prepare(
        "INSERT OR IGNORE INTO christmas_credit_ledger (id, user_id, delta, reason, reference_id, created_at) SELECT ?, ?, ?, 'christmas_refund', ?, ? WHERE EXISTS (SELECT 1 FROM secure_drop_credit_accounts WHERE user_id=? AND month_key=? AND christmas_expires_at>?)"
      ).bind("refund:" + transferId, userId, holidayRefund, transferId, now, userId, month, now));
    }
    statements.push(env.DB.prepare(
      "UPDATE secure_drop_credit_accounts SET christmas_balance=MIN(christmas_granted_credits, christmas_balance+?), updated_at=? WHERE user_id=? AND month_key=? AND christmas_expires_at>? AND changes()=1"
    ).bind(holidayRefund, now, userId, month, now));
  }
  if (regularRefund > 0) {
    if (regular.refundRow) {
      statements.push(env.DB.prepare(
        "UPDATE secure_drop_credit_ledger SET delta=delta+? WHERE id=? AND delta=? AND EXISTS (SELECT 1 FROM secure_drop_credit_accounts WHERE user_id=? AND month_key=?)"
      ).bind(regularRefund, regular.refundRow.id, Number(regular.refundRow.delta), userId, month));
    } else {
      statements.push(env.DB.prepare(
        "INSERT OR IGNORE INTO secure_drop_credit_ledger (id, user_id, month_key, delta, reason, reference_id, created_at) SELECT ?, ?, ?, ?, 'upload_refund', ?, ? WHERE EXISTS (SELECT 1 FROM secure_drop_credit_accounts WHERE user_id=? AND month_key=?)"
      ).bind("refund:" + transferId, userId, month, regularRefund, transferId, now, userId, month));
    }
    statements.push(env.DB.prepare(
      "UPDATE secure_drop_credit_accounts SET balance=MIN(granted_credits, balance+?), updated_at=? WHERE user_id=? AND month_key=? AND changes()=1"
    ).bind(regularRefund, now, userId, month));
  }
  if (statements.length) await env.DB.batch(statements);
  return { christmas: holidayRefund, monthly: regularRefund };
}

async function lookupSenderSigningKey(env, ownerId) {
  const row = await env.DB.prepare(
    "SELECT identity_signing_public_key FROM user_keys WHERE user_id=?"
  ).bind(ownerId).first();
  return typeof row?.identity_signing_public_key === "string" ? row.identity_signing_public_key : null;
}

async function lookupRecipient(env, ownerId, recipientValue) {
  if (typeof recipientValue !== "string" ||
      (!UUID_PATTERN.test(recipientValue) && !USER_ID_PATTERN.test(recipientValue))) return null;
  const recipient = await env.DB.prepare(
    "SELECT u.id, u.user_id, k.identity_public_key FROM users u JOIN user_keys k ON k.user_id=u.id WHERE u.id=? OR u.user_id=? LIMIT 1"
  ).bind(recipientValue, recipientValue).first();
  if (!recipient || recipient.id === ownerId ||
      typeof recipient.identity_public_key !== "string" || !recipient.identity_public_key) return null;
  const [userA, userB] = ownerId < recipient.id ? [ownerId, recipient.id] : [recipient.id, ownerId];
  const contact = await env.DB.prepare(
    "SELECT 1 AS ok FROM verified_contact_pairs WHERE user_a_id=? AND user_b_id=?"
  ).bind(userA, userB).first();
  return contact ? recipient : null;
}

async function createPendingTransfer(env, details) {
  const {
    transferId, ownerId, recipientId, month, objectKey, tokenHash, originalBytes,
    storedBytes, envelopeJson, credits, now, expiresAt, priority, capacityLimit
  } = details;
  const results = await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO christmas_credit_ledger (id, user_id, delta, reason, reference_id, created_at) SELECT 'upload:' || ?, user_id, -MIN(christmas_balance, ?), 'christmas_upload_debit', ?, ? FROM secure_drop_credit_accounts WHERE user_id=? AND month_key=? AND christmas_expires_at>? AND christmas_balance>0 AND balance+christmas_balance>=? AND ((SELECT COALESCE(SUM(stored_size_bytes),0) FROM secure_drop_transfers WHERE storage_backend='d1' AND status IN ('pending','ready','deleting')) + (SELECT COALESCE(SUM(c.chunk_size_bytes),0) FROM secure_drop_file_chunks c WHERE NOT EXISTS (SELECT 1 FROM secure_drop_transfers t WHERE t.id=c.transfer_id AND t.storage_backend='d1')) + ?) <= ?"
    ).bind(transferId, credits, transferId, now, ownerId, month, now, credits, storedBytes, capacityLimit),
    env.DB.prepare(
      "UPDATE secure_drop_credit_accounts SET christmas_balance=christmas_balance-MIN(CASE WHEN christmas_expires_at>? THEN christmas_balance ELSE 0 END, ?), balance=balance-MAX(0, ?-CASE WHEN christmas_expires_at>? THEN christmas_balance ELSE 0 END), updated_at=? WHERE user_id=? AND month_key=? AND balance+CASE WHEN christmas_expires_at>? THEN christmas_balance ELSE 0 END>=? AND ((SELECT COALESCE(SUM(stored_size_bytes),0) FROM secure_drop_transfers WHERE storage_backend='d1' AND status IN ('pending','ready','deleting')) + (SELECT COALESCE(SUM(c.chunk_size_bytes),0) FROM secure_drop_file_chunks c WHERE NOT EXISTS (SELECT 1 FROM secure_drop_transfers t WHERE t.id=c.transfer_id AND t.storage_backend='d1')) + ?) <= ?"
    ).bind(now, credits, credits, now, now, ownerId, month, now, credits, storedBytes, capacityLimit),
    env.DB.prepare(
      "INSERT INTO secure_drop_transfers (id, user_id, month_key, object_key, token_hash, original_size_bytes, stored_size_bytes, created_at, expires_at, download_count, paid_download_count, download_limit, recipient_user_id, key_envelope_json, status, updated_at, storage_backend, priority) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 3, ?, ?, 'pending', ?, 'd1', ? WHERE changes()=1"
    ).bind(transferId, ownerId, month, objectKey, tokenHash, originalBytes, storedBytes, now, expiresAt, recipientId, envelopeJson, now, priority),
    env.DB.prepare(
      "INSERT INTO secure_drop_credit_ledger (id, user_id, month_key, delta, reason, reference_id, created_at) SELECT ?, ?, ?, -MAX(0, ?-COALESCE((SELECT -delta FROM christmas_credit_ledger WHERE user_id=? AND reference_id=? AND reason='christmas_upload_debit'),0)), 'upload_debit', ?, ? WHERE EXISTS (SELECT 1 FROM secure_drop_transfers WHERE id=? AND status='pending') AND ?-COALESCE((SELECT -delta FROM christmas_credit_ledger WHERE user_id=? AND reference_id=? AND reason='christmas_upload_debit'),0)>0"
    ).bind("debit:" + transferId, ownerId, month, credits, ownerId, transferId, transferId, now, transferId, credits, ownerId, transferId)
  ]);
  return Number(results?.[1]?.meta?.changes || 0) === 1 &&
    Number(results?.[2]?.meta?.changes || 0) === 1;
}

async function digestBytes(value) {
  const hash = await crypto.subtle.digest("SHA-256", value);
  return [...new Uint8Array(hash)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function readBodyBounded(body, maxBytes, overflowCode = "STORED_SIZE_LIMIT_EXCEEDED") {
  if (!body) throw new Error("UPLOAD_BODY_REQUIRED");
  const reader = body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(overflowCode);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

async function getD1StorageUsedBytes(env) {
  const row = await env.DB.prepare(
    "SELECT (SELECT COALESCE(SUM(stored_size_bytes),0) FROM secure_drop_transfers WHERE storage_backend='d1' AND status IN ('pending','ready','deleting')) + (SELECT COALESCE(SUM(c.chunk_size_bytes),0) FROM secure_drop_file_chunks c WHERE NOT EXISTS (SELECT 1 FROM secure_drop_transfers t WHERE t.id=c.transfer_id AND t.storage_backend='d1')) AS used_bytes"
  ).first();
  return Number(row?.used_bytes || 0);
}

async function preemptPendingUploads(env, requestedBytes, now, ownerUserId) {
  const usedBytes = await getD1StorageUsedBytes(env);
  const requiredBytes = Math.max(0, usedBytes + requestedBytes - D1_STORAGE_CAPACITY_BYTES);
  if (!requiredBytes) return true;
  const candidates = await env.DB.prepare(
    "SELECT id, stored_size_bytes FROM secure_drop_transfers WHERE storage_backend='d1' AND status='pending' AND priority=0 AND user_id=? AND updated_at<=? ORDER BY updated_at ASC LIMIT 200"
  ).bind(ownerUserId, now - PENDING_GRACE_MS).all();
  const selected = [];
  let released = 0;
  for (const row of candidates.results || []) {
    selected.push(row);
    released += Number(row.stored_size_bytes || 0);
    if (released >= requiredBytes) break;
  }
  if (released < requiredBytes) return false;

  for (const row of selected) {
    // Claim the reservation first: pending -> deleting is the lock that
    // stops a concurrent finalize/chunk insert, and the preempted-upload
    // record is written in the same batch (gated on the claim having
    // changed a row) so the stale-transfer janitor can finish the refund
    // and deletion if anything below fails. The refund itself goes
    // through refundCredits so the Christmas/monthly split is restored
    // from both ledgers instead of refunding only the monthly debit.
    const claim = await env.DB.batch([
      env.DB.prepare(
        "UPDATE secure_drop_transfers SET status='deleting', updated_at=? WHERE id=? AND storage_backend='d1' AND status='pending' AND priority=0 AND user_id=? AND updated_at<=? RETURNING id, user_id, month_key"
      ).bind(now, row.id, ownerUserId, now - PENDING_GRACE_MS),
      env.DB.prepare(
        "INSERT OR IGNORE INTO secure_drop_preempted_uploads (transfer_id, user_id, recipient_user_id, month_key, original_size_bytes, stored_size_bytes, created_at) SELECT id, user_id, recipient_user_id, month_key, original_size_bytes, stored_size_bytes, ? FROM secure_drop_transfers WHERE id=? AND storage_backend='d1' AND status='deleting' AND priority=0 AND changes()=1"
      ).bind(now, row.id)
    ]);
    const claimed = claim?.[0]?.results?.[0] || null;
    if (!claimed) continue;
    try {
      await refundCredits(env, claimed.user_id, claimed.month_key, null, row.id, now);
    } catch {
      // Claimed and recorded as preempted; cleanupStaleTransfers retries
      // the refund (idempotently) and the deletion after the grace window.
      continue;
    }
    await env.DB.batch([
      env.DB.prepare("DELETE FROM secure_drop_file_chunks WHERE transfer_id=?").bind(row.id),
      env.DB.prepare(
        "DELETE FROM secure_drop_transfers WHERE id=? AND storage_backend='d1' AND status='deleting' AND priority=0 AND NOT EXISTS (SELECT 1 FROM secure_drop_file_chunks WHERE transfer_id=?) AND EXISTS (SELECT 1 FROM secure_drop_preempted_uploads WHERE transfer_id=?)"
      ).bind(row.id, row.id, row.id)
    ]);
  }
  return (await getD1StorageUsedBytes(env)) + requestedBytes <= D1_STORAGE_CAPACITY_BYTES;
}

async function verifyR2ObjectAbsent(env, objectKey) {
  try {
    await env.SECURE_DROP_R2.delete(objectKey);
    const remaining = await env.SECURE_DROP_R2.head(objectKey);
    return remaining === null;
  } catch {
    return false;
  }
}

async function queueDeletionVerification(env, transferId, objectKey, now, reason) {
  await env.DB.prepare(
    "INSERT INTO secure_drop_deletion_jobs (transfer_id, object_key, reason, attempts, next_attempt_at, created_at, updated_at) VALUES (?, ?, ?, 0, ?, ?, ?) ON CONFLICT(transfer_id) DO UPDATE SET object_key=excluded.object_key, reason=excluded.reason, next_attempt_at=MIN(secure_drop_deletion_jobs.next_attempt_at, excluded.next_attempt_at), updated_at=excluded.updated_at"
  ).bind(transferId, objectKey, reason, now, now, now).run();
}

async function verifyAndFinalizeDeletion(env, transferId, objectKey, now, reason = "user_delete", storageBackend = "r2") {
  if (storageBackend === "d1") {
    try {
      await env.DB.prepare("DELETE FROM secure_drop_file_chunks WHERE transfer_id=?").bind(transferId).run();
      const remaining = await env.DB.prepare(
        "SELECT COUNT(*) AS count FROM secure_drop_file_chunks WHERE transfer_id=?"
      ).bind(transferId).first();
      if (Number(remaining?.count || 0) !== 0) return false;
      await env.DB.batch([
        env.DB.prepare("DELETE FROM secure_drop_transfers WHERE id=? AND status='deleting' AND storage_backend='d1'").bind(transferId),
        env.DB.prepare("DELETE FROM secure_drop_deletion_jobs WHERE transfer_id=?").bind(transferId)
      ]);
      const transfer = await env.DB.prepare("SELECT 1 AS present FROM secure_drop_transfers WHERE id=?").bind(transferId).first();
      return !transfer;
    } catch {
      return false;
    }
  }
  const absent = await verifyR2ObjectAbsent(env, objectKey);
  if (!absent) {
    await queueDeletionVerification(env, transferId, objectKey, now, reason).catch(() => {});
    return false;
  }
  await env.DB.batch([
    env.DB.prepare("DELETE FROM secure_drop_transfers WHERE id=? AND status='deleting'").bind(transferId),
    env.DB.prepare("DELETE FROM secure_drop_deletion_jobs WHERE transfer_id=?").bind(transferId)
  ]);
  return true;
}

async function processDeletionJobs(env, now) {
  const rows = await env.DB.prepare(
    "SELECT transfer_id, object_key, reason, attempts FROM secure_drop_deletion_jobs WHERE next_attempt_at<=? ORDER BY next_attempt_at LIMIT ?"
  ).bind(now, CLEANUP_BATCH_SIZE).all();
  for (const row of rows.results || []) {
    const absent = await verifyR2ObjectAbsent(env, row.object_key);
    if (absent) {
      if (row.reason === "upload_rollback") {
        const transfer = await env.DB.prepare(
          "SELECT user_id, month_key FROM secure_drop_transfers WHERE id=? AND status='deleting'"
        ).bind(row.transfer_id).first();
        if (transfer && transfer.month_key === secureDropMonthKey(now)) {
          try {
            // refundCredits derives the full split from both ledgers;
            // a Christmas-only debit has no monthly ledger row at all.
            await refundCredits(env, transfer.user_id, transfer.month_key, null, row.transfer_id, now);
          } catch {
            continue;
          }
        }
      }
      await env.DB.batch([
        env.DB.prepare("DELETE FROM secure_drop_transfers WHERE id=? AND status='deleting'").bind(row.transfer_id),
        env.DB.prepare("DELETE FROM secure_drop_deletion_jobs WHERE transfer_id=?").bind(row.transfer_id)
      ]);
      continue;
    }
    const attempts = Number(row.attempts || 0) + 1;
    const delay = Math.min(60 * 60 * 1000, 30_000 * (2 ** Math.min(attempts - 1, 7)));
    await env.DB.prepare(
      "UPDATE secure_drop_deletion_jobs SET attempts=?, next_attempt_at=?, updated_at=? WHERE transfer_id=?"
    ).bind(attempts, now + delay, now, row.transfer_id).run();
  }
}

async function abandonPendingTransfer(env, transfer, credits, now) {
  if (transfer.storageBackend === "d1") {
    try {
      // Refund first, through the single refund path, so the
      // Christmas/monthly split is restored from both ledgers instead
      // of converting the whole amount into monthly balance. If the
      // deletion below fails, the stale-transfer janitor retries both;
      // the refund is idempotent.
      const current = await env.DB.prepare(
        "SELECT status FROM secure_drop_transfers WHERE id=?"
      ).bind(transfer.id).first();
      if (current && current.status !== "pending") return;
      await refundCredits(env, transfer.ownerId, transfer.month, credits, transfer.id, now);
      await env.DB.batch([
        env.DB.prepare("DELETE FROM secure_drop_file_chunks WHERE transfer_id=?").bind(transfer.id),
        env.DB.prepare(
          "DELETE FROM secure_drop_transfers WHERE id=? AND status='pending' AND storage_backend='d1' AND NOT EXISTS (SELECT 1 FROM secure_drop_file_chunks WHERE transfer_id=?)"
        ).bind(transfer.id, transfer.id)
      ]);
      const [remainingChunks, remainingTransfer] = await Promise.all([
        env.DB.prepare("SELECT COUNT(*) AS count FROM secure_drop_file_chunks WHERE transfer_id=?").bind(transfer.id).first(),
        env.DB.prepare("SELECT 1 AS present FROM secure_drop_transfers WHERE id=?").bind(transfer.id).first()
      ]);
      if (Number(remainingChunks?.count || 0) !== 0 || remainingTransfer) {
        throw new Error("D1_UPLOAD_ROLLBACK_UNVERIFIED");
      }
    } catch {
      // The refund is idempotent and the deletion batch is atomic, so
      // the stale-transfer janitor can safely retry both later.
      return;
    }
    return;
  }
  const objectDeleted = await verifyR2ObjectAbsent(env, transfer.objectKey);
  let refundCompleted = false;
  try {
    await refundCredits(env, transfer.ownerId, transfer.month, credits, transfer.id, now);
    refundCompleted = true;
  } catch {}
  if (objectDeleted && refundCompleted) {
    await env.DB.prepare("DELETE FROM secure_drop_transfers WHERE id=? AND status='pending'").bind(transfer.id).run().catch(() => {});
    await env.DB.prepare("DELETE FROM secure_drop_deletion_jobs WHERE transfer_id=?").bind(transfer.id).run().catch(() => {});
  } else {
    await env.DB.prepare(
      "UPDATE secure_drop_transfers SET status='deleting', updated_at=? WHERE id=?"
    ).bind(now, transfer.id).run().catch(() => {});
    await queueDeletionVerification(env, transfer.id, transfer.objectKey, now, "upload_rollback").catch(() => {});
  }
}

async function reconcileD1ChunkStorage(env, now) {
  await env.DB.prepare(
    "UPDATE secure_drop_transfers SET status='deleting', updated_at=? WHERE storage_backend='d1' AND status='ready' AND ((SELECT COUNT(*) FROM secure_drop_file_chunks WHERE transfer_id=secure_drop_transfers.id)<>CAST((stored_size_bytes + 524287) / 524288 AS INTEGER) OR (SELECT COALESCE(SUM(chunk_size_bytes),0) FROM secure_drop_file_chunks WHERE transfer_id=secure_drop_transfers.id)<>stored_size_bytes OR (SELECT MIN(chunk_index) FROM secure_drop_file_chunks WHERE transfer_id=secure_drop_transfers.id)<>0 OR (SELECT MAX(chunk_index) FROM secure_drop_file_chunks WHERE transfer_id=secure_drop_transfers.id)<>CAST((stored_size_bytes + 524287) / 524288 AS INTEGER)-1)"
  ).bind(now).run();
  await env.DB.prepare(
    "DELETE FROM secure_drop_file_chunks WHERE NOT EXISTS (SELECT 1 FROM secure_drop_transfers WHERE id=secure_drop_file_chunks.transfer_id AND storage_backend='d1')"
  ).run();
  const [orphaned, incomplete] = await Promise.all([
    env.DB.prepare(
      "SELECT COUNT(*) AS count FROM secure_drop_file_chunks c WHERE NOT EXISTS (SELECT 1 FROM secure_drop_transfers t WHERE t.id=c.transfer_id AND t.storage_backend='d1')"
    ).first(),
    env.DB.prepare(
      "SELECT COUNT(*) AS count FROM secure_drop_transfers t WHERE t.storage_backend='d1' AND t.status='ready' AND ((SELECT COUNT(*) FROM secure_drop_file_chunks WHERE transfer_id=t.id)<>CAST((t.stored_size_bytes + 524287) / 524288 AS INTEGER) OR (SELECT COALESCE(SUM(chunk_size_bytes),0) FROM secure_drop_file_chunks WHERE transfer_id=t.id)<>t.stored_size_bytes)"
    ).first()
  ]);
  return Number(orphaned?.count || 0) === 0 && Number(incomplete?.count || 0) === 0;
}

async function cleanupStaleTransfers(env, now) {
  const rows = await env.DB.prepare(
    "SELECT id, user_id, month_key, object_key, storage_backend, status FROM secure_drop_transfers WHERE (status='pending' AND updated_at<=?) OR (status='deleting' AND updated_at<=?) OR (status='ready' AND expires_at<=?) ORDER BY updated_at LIMIT ?"
  ).bind(now - PENDING_GRACE_MS, now - PENDING_GRACE_MS, now, CLEANUP_BATCH_SIZE).all();
  for (const row of rows.results || []) {
    if (row.storage_backend === "d1") {
      await env.DB.prepare("DELETE FROM secure_drop_file_chunks WHERE transfer_id=?").bind(row.id).run();
      const remaining = await env.DB.prepare(
        "SELECT COUNT(*) AS count FROM secure_drop_file_chunks WHERE transfer_id=?"
      ).bind(row.id).first();
      if (Number(remaining?.count || 0) !== 0) continue;
    } else {
      if (!env.SECURE_DROP_R2) continue;
      const objectDeleted = await verifyR2ObjectAbsent(env, row.object_key);
      if (!objectDeleted) {
        await queueDeletionVerification(env, row.id, row.object_key, now, "stale_transfer").catch(() => {});
        continue;
      }
    }
    if (row.month_key === secureDropMonthKey(now) &&
        (row.status === "pending" ||
         // A preemption that was claimed (pending -> deleting) but whose
         // refund/deletion did not finish is completed here. A plain
         // user deletion of a ready file has no preempted record and is
         // never refunded.
         (row.status === "deleting" && await env.DB.prepare(
           "SELECT 1 AS found FROM secure_drop_preempted_uploads WHERE transfer_id=?"
         ).bind(row.id).first()))) {
      try {
        // refundCredits derives the full split from both ledgers; a
        // Christmas-only debit has no monthly ledger row at all.
        await refundCredits(env, row.user_id, row.month_key, null, row.id, now);
      } catch {
        continue;
      }
    }
    await env.DB.prepare("DELETE FROM secure_drop_transfers WHERE id=?").bind(row.id).run();
    await env.DB.prepare("DELETE FROM secure_drop_deletion_jobs WHERE transfer_id=?").bind(row.id).run();
  }
}

async function purgeOldMonthD1Only(env, now) {
  const current = secureDropMonthKey(now);
  const pending = await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM secure_drop_transfers WHERE storage_backend='d1' AND month_key<>? AND status='pending'"
  ).bind(current).first();
  if (Number(pending?.count || 0) > 0) return false;
  await env.DB.prepare(
    "DELETE FROM secure_drop_file_chunks WHERE transfer_id IN (SELECT id FROM secure_drop_transfers WHERE storage_backend='d1' AND month_key<>?)"
  ).bind(current).run();
  const remaining = await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM secure_drop_file_chunks c JOIN secure_drop_transfers t ON t.id=c.transfer_id WHERE t.storage_backend='d1' AND t.month_key<>?"
  ).bind(current).first();
  if (Number(remaining?.count || 0) !== 0) return false;
  await env.DB.prepare(
    "DELETE FROM secure_drop_transfers WHERE storage_backend='d1' AND month_key<>?"
  ).bind(current).run();
  const legacy = await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM secure_drop_transfers WHERE storage_backend='r2' AND month_key<>?"
  ).bind(current).first();
  return Number(legacy?.count || 0) === 0;
}

async function purgeOldMonthObjects(env, now) {
  const bucket = env.SECURE_DROP_R2;
  const current = secureDropMonthKey(now);
  let state = await env.DB.prepare(
    "SELECT current_month, cursor, completed_at FROM secure_drop_maintenance WHERE id=1"
  ).first();
  if (!state || state.current_month !== current) {
    await env.DB.prepare(
      "INSERT INTO secure_drop_maintenance (id, current_month, cursor, completed_at) VALUES (1, ?, NULL, NULL) ON CONFLICT(id) DO UPDATE SET current_month=excluded.current_month, cursor=NULL, completed_at=NULL"
    ).bind(current).run();
    state = { current_month: current, cursor: null, completed_at: null };
  }
  const inFlightOldMonth = await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM secure_drop_transfers WHERE month_key<>? AND status='pending'"
  ).bind(current).first();
  if (Number(inFlightOldMonth?.count || 0) > 0) return false;
  if (state.completed_at) return true;

  let cursor = state.cursor || undefined;
  for (let index = 0; index < CLEANUP_MAX_PAGES_PER_RUN; index += 1) {
    const page = await bucket.list({
      prefix: "secure-drop/",
      limit: CLEANUP_PAGE_SIZE,
      ...(cursor ? { cursor } : {})
    });
    const obsolete = (page.objects || []).filter((item) => {
      const parts = item.key.split("/");
      return parts.length >= 3 && parts[0] === "secure-drop" && parts[1] !== current;
    }).map((item) => item.key);
    if (obsolete.length) {
      await bucket.delete(obsolete);
      for (const key of obsolete) {
        const remaining = await bucket.head(key);
        if (remaining !== null) throw new Error("R2_DELETION_VERIFICATION_FAILED");
      }
    }

    if (page.truncated) {
      cursor = page.cursor;
      await env.DB.prepare(
        "UPDATE secure_drop_maintenance SET cursor=?, completed_at=NULL WHERE id=1 AND current_month=?"
      ).bind(cursor, current).run();
    } else {
      await env.DB.prepare(
        "DELETE FROM secure_drop_file_chunks WHERE transfer_id IN (SELECT id FROM secure_drop_transfers WHERE storage_backend='d1' AND month_key<>?)"
      ).bind(current).run();
      const remainingChunks = await env.DB.prepare(
        "SELECT COUNT(*) AS count FROM secure_drop_file_chunks c JOIN secure_drop_transfers t ON t.id=c.transfer_id WHERE t.storage_backend='d1' AND t.month_key<>?"
      ).bind(current).first();
      if (Number(remainingChunks?.count || 0) !== 0) throw new Error("D1_CHUNK_DELETION_VERIFICATION_FAILED");
      await env.DB.batch([
        env.DB.prepare("DELETE FROM secure_drop_deletion_jobs WHERE transfer_id IN (SELECT id FROM secure_drop_transfers WHERE month_key<>?)").bind(current),
        env.DB.prepare("DELETE FROM secure_drop_preempted_uploads WHERE month_key<>?").bind(current),
        env.DB.prepare("DELETE FROM secure_drop_transfers WHERE month_key<>?").bind(current),
        env.DB.prepare("DELETE FROM secure_drop_credit_ledger WHERE month_key<>?").bind(current),
        env.DB.prepare("DELETE FROM secure_drop_credit_accounts WHERE month_key<>?").bind(current),
        env.DB.prepare(
          "UPDATE secure_drop_maintenance SET cursor=NULL, completed_at=? WHERE id=1 AND current_month=?"
        ).bind(now, current)
      ]);
      return true;
    }
  }
  return false;
}


/**
 * Applies one logical download operation exactly once.
 * Reusing the client request ID returns the committed operation without a
 * second allowance increment or credit debit.
 */
export async function consumeSecureDropDownload(env, details) {
  const { requestId, transferId, userId, month, credits, now } = details;
  const existing = await env.DB.prepare(
    "SELECT transfer_id, user_id, month_key, attempt_count FROM secure_drop_download_requests WHERE request_id=?"
  ).bind(requestId).first();
  if (existing) {
    if (existing.transfer_id !== transferId || existing.user_id !== userId || existing.month_key !== month) {
      return { ok: false, conflict: true };
    }
    const replay = await env.DB.prepare(
      "UPDATE secure_drop_download_requests SET attempt_count=2 " +
      "WHERE request_id=? AND transfer_id=? AND user_id=? AND month_key=? AND attempt_count=1 AND created_at>=? " +
      "RETURNING request_id"
    ).bind(requestId, transferId, userId, month, now - DOWNLOAD_REQUEST_RETRY_WINDOW_MS).first();
    return replay ? { ok: true, replayed: true } : { ok: false, retryLimit: true };
  }

  const results = await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO secure_drop_download_requests (request_id, transfer_id, user_id, month_key, download_count_after, paid_download_count_after, christmas_credits, monthly_credits, created_at) " +
      // Cap the free count at the limit so the 0013 CHECK
      // (download_count BETWEEN 0 AND 3) holds on the 4th and later
      // (paid) downloads; paid_download_count tracks those instead.
      // A legacy row above the limit is normalized back to it here,
      // which preserves the total via paid_download_count.
      "SELECT ?, t.id, t.recipient_user_id, t.month_key, MIN(3, t.download_count+1), " +
      "t.paid_download_count+CASE WHEN t.download_count>=3 THEN 1 ELSE 0 END, " +
      "CASE WHEN t.download_count>=3 AND a.christmas_expires_at>? THEN MIN(a.christmas_balance, ?) ELSE 0 END, " +
      "CASE WHEN t.download_count>=3 THEN MAX(0, ?-CASE WHEN a.christmas_expires_at>? THEN MIN(a.christmas_balance, ?) ELSE 0 END) ELSE 0 END, ? " +
      "FROM secure_drop_transfers t JOIN secure_drop_credit_accounts a ON a.user_id=t.recipient_user_id AND a.month_key=t.month_key " +
      "WHERE t.id=? AND t.recipient_user_id=? AND t.month_key=? AND t.status='ready' AND t.expires_at>? " +
      "AND (t.download_count<3 OR a.balance+CASE WHEN a.christmas_expires_at>? THEN a.christmas_balance ELSE 0 END>=?) " +
      "ON CONFLICT(request_id) DO NOTHING"
    ).bind(requestId, now, credits, credits, now, credits, now, transferId, userId, month, now, now, credits),
    env.DB.prepare(
      "UPDATE secure_drop_credit_accounts SET " +
      "christmas_balance=christmas_balance-(SELECT christmas_credits FROM secure_drop_download_requests WHERE request_id=? AND transfer_id=? AND user_id=?), " +
      "balance=balance-(SELECT monthly_credits FROM secure_drop_download_requests WHERE request_id=? AND transfer_id=? AND user_id=?), " +
      "updated_at=? WHERE user_id=? AND month_key=? AND changes()=1 " +
      "AND EXISTS (SELECT 1 FROM secure_drop_download_requests WHERE request_id=? AND transfer_id=? AND user_id=?) " +
      "AND christmas_balance>=COALESCE((SELECT christmas_credits FROM secure_drop_download_requests WHERE request_id=?),0) " +
      "AND balance>=COALESCE((SELECT monthly_credits FROM secure_drop_download_requests WHERE request_id=?),0)"
    ).bind(requestId, transferId, userId, requestId, transferId, userId, now, userId, month,
      requestId, transferId, userId, requestId, requestId),
    env.DB.prepare(
      "UPDATE secure_drop_transfers SET " +
      "download_count=(SELECT download_count_after FROM secure_drop_download_requests WHERE request_id=?), " +
      "paid_download_count=(SELECT paid_download_count_after FROM secure_drop_download_requests WHERE request_id=?), " +
      "updated_at=? WHERE id=? AND recipient_user_id=? AND month_key=? AND status='ready' AND expires_at>? " +
      "AND changes()=1 AND EXISTS (SELECT 1 FROM secure_drop_download_requests WHERE request_id=? AND transfer_id=? AND user_id=?) " +
      "RETURNING download_count, paid_download_count"
    ).bind(requestId, requestId, now, transferId, userId, month, now, requestId, transferId, userId),
    env.DB.prepare(
      "INSERT INTO christmas_credit_ledger (id, user_id, delta, reason, reference_id, created_at) " +
      "SELECT 'download:' || q.request_id, q.user_id, -q.christmas_credits, 'christmas_download_debit', q.request_id, ? " +
      "FROM secure_drop_download_requests q JOIN secure_drop_transfers t ON t.id=q.transfer_id " +
      "WHERE q.request_id=? AND q.christmas_credits>0 AND t.download_count=q.download_count_after AND t.paid_download_count=q.paid_download_count_after " +
      "AND NOT EXISTS (SELECT 1 FROM christmas_credit_ledger l WHERE l.user_id=q.user_id AND l.reason='christmas_download_debit' AND l.reference_id=q.request_id)"
    ).bind(now, requestId),
    env.DB.prepare(
      "INSERT INTO secure_drop_credit_ledger (id, user_id, month_key, delta, reason, reference_id, created_at) " +
      "SELECT 'download:' || q.request_id, q.user_id, q.month_key, -q.monthly_credits, 'download_debit', q.request_id, ? " +
      "FROM secure_drop_download_requests q JOIN secure_drop_transfers t ON t.id=q.transfer_id " +
      "WHERE q.request_id=? AND q.monthly_credits>0 AND t.download_count=q.download_count_after AND t.paid_download_count=q.paid_download_count_after " +
      "AND NOT EXISTS (SELECT 1 FROM secure_drop_credit_ledger l WHERE l.user_id=q.user_id AND l.month_key=q.month_key AND l.reason='download_debit' AND l.reference_id=q.request_id)"
    ).bind(now, requestId)
  ]);

  const consumed = results?.[2]?.results?.[0] || null;
  if (consumed) return { ok: true, replayed: false, ...consumed };

  const replay = await env.DB.prepare(
    "SELECT transfer_id, user_id, month_key FROM secure_drop_download_requests WHERE request_id=?"
  ).bind(requestId).first();
  if (replay) {
    if (replay.transfer_id !== transferId || replay.user_id !== userId || replay.month_key !== month) {
      return { ok: false, conflict: true };
    }
    const retry = await env.DB.prepare(
      "UPDATE secure_drop_download_requests SET attempt_count=2 " +
      "WHERE request_id=? AND transfer_id=? AND user_id=? AND month_key=? AND attempt_count=1 AND created_at>=? " +
      "RETURNING request_id"
    ).bind(requestId, transferId, userId, month, now - DOWNLOAD_REQUEST_RETRY_WINDOW_MS).first();
    return retry ? { ok: true, replayed: true } : { ok: false, retryLimit: true };
  }
  return { ok: false, conflict: false };
}

export async function handleSecureDropApi(request, env, context) {
  const { path, method, readCookie, getSession, sameOrigin, checkRateLimit } = context;
  if (!path.startsWith("/api/secure-drop/")) return null;

  if (method !== "GET" && !sameOrigin(request)) return json({ error: "ORIGIN_REJECTED" }, 403);

  let session;
  try {
    session = await getSession(env, readCookie(request));
  } catch {
    return json({ error: "AUTH_UNAVAILABLE" }, 503);
  }
  if (!session) return json({ error: "UNAUTHENTICATED" }, 401);
  const now = Date.now();
  const currentMonth = secureDropMonthKey(now);

  if (path === "/api/secure-drop/credits" && method === "GET") {
    const [account, usedBytes] = await Promise.all([
      ensureMonthlyAccount(env, session.id, currentMonth, now),
      getD1StorageUsedBytes(env)
    ]);
    return json({
      month: currentMonth,
      granted: Number(account?.granted_credits || MONTHLY_CREDITS),
      balance: Number(account?.balance ?? 0),
      christmasReferralCount: Number((await env.DB.prepare("SELECT COUNT(*) AS count FROM christmas_referrals WHERE inviter_user_id=?").bind(session.id).first())?.count || 0),
      christmasBalance: Number(account?.christmas_balance ?? 0),
      christmasGranted: Number(account?.christmas_granted_credits ?? 0),
      christmasExpiresAt: Number(account?.christmas_expires_at ?? 0) || null,
      christmasCampaignActive: now >= CHRISTMAS_CAMPAIGN_START && now < CHRISTMAS_REGISTRATION_END,
      creditsPerMB: 1,
      priorityCreditsPerMB: PRIORITY_CREDIT_MULTIPLIER,
      billingBasis: "measured_encrypted_stored_bytes",
      storageBackend: "d1-chunks",
      storageUsedBytes: usedBytes,
      storageCapacityBytes: D1_STORAGE_CAPACITY_BYTES,
      storageSoftLimitBytes: D1_STORAGE_SOFT_LIMIT_BYTES,
      uploadsPaused: usedBytes >= D1_STORAGE_SOFT_LIMIT_BYTES,
      chunkSizeBytes: D1_CHUNK_SIZE_BYTES,
      maxStoredBytes: MAX_STORED_BYTES,
      maxOriginalBytes: MAX_ORIGINAL_BYTES,
      originalSizeIsClientReported: true,
      resetAt: secureDropNextMonthStart(now)
    });
  }

  if (path === "/api/secure-drop/files" && method === "GET") {
    const rows = await env.DB.prepare(
      "SELECT t.id, t.user_id, t.recipient_user_id, owner.user_id AS owner_user_name, recipient.user_id AS recipient_user_name, t.original_size_bytes, t.stored_size_bytes, t.created_at, t.expires_at, t.download_count, t.paid_download_count, t.download_limit, t.key_envelope_json, t.status, t.priority FROM secure_drop_transfers t JOIN users owner ON owner.id=t.user_id JOIN users recipient ON recipient.id=t.recipient_user_id LEFT JOIN verified_contact_pairs contacts ON contacts.user_a_id=CASE WHEN t.user_id<t.recipient_user_id THEN t.user_id ELSE t.recipient_user_id END AND contacts.user_b_id=CASE WHEN t.user_id<t.recipient_user_id THEN t.recipient_user_id ELSE t.user_id END WHERE (t.user_id=? OR (t.recipient_user_id=? AND contacts.user_a_id IS NOT NULL)) AND t.month_key=? AND t.expires_at>? AND t.status='ready' ORDER BY t.created_at DESC LIMIT 100"
    ).bind(session.id, session.id, currentMonth, now).all();
    const preempted = await env.DB.prepare(
      "SELECT p.transfer_id, recipient.user_id AS peer_user_id, p.original_size_bytes, p.stored_size_bytes, p.created_at FROM secure_drop_preempted_uploads p JOIN users recipient ON recipient.id=p.recipient_user_id WHERE p.user_id=? AND p.month_key=? AND p.acknowledged_at IS NULL ORDER BY p.created_at ASC LIMIT 20"
    ).bind(session.id, currentMonth).all();
    return json({
      files: (rows.results || []).map((row) => {
        const received = row.recipient_user_id === session.id;
        return {
          id: row.id,
          direction: received ? "received" : "sent",
          peerUserId: received ? row.owner_user_name : row.recipient_user_name,
          senderUserId: row.owner_user_name,
          originalSizeBytes: Number(row.original_size_bytes),
          originalSizeIsClientReported: true,
          storedSizeBytes: Number(row.stored_size_bytes),
          createdAt: Number(row.created_at),
          expiresAt: Number(row.expires_at),
          downloadCount: secureDropDownloadTotal(row.download_count, row.paid_download_count),
          downloadLimit: DOWNLOAD_LIMIT,
          downloadsRemaining: Math.max(0, DOWNLOAD_LIMIT - Number(row.download_count)),
          downloadCreditsRequired: received && Number(row.download_count) >= DOWNLOAD_LIMIT
            ? secureDropCreditsForBytes(Number(row.stored_size_bytes))
            : 0,
          priority: Number(row.priority || 0) === 1,
          ...(received ? {
            downloadPath: "/api/secure-drop/download/" + row.id,
            keyEnvelope: (() => { try { return JSON.parse(row.key_envelope_json); } catch { return null; } })()
          } : {})
        };
      }),
      preemptedUploads: (preempted.results || []).map((row) => ({
        transferId: row.transfer_id,
        peerUserId: row.peer_user_id,
        originalSizeBytes: Number(row.original_size_bytes),
        storedSizeBytes: Number(row.stored_size_bytes),
        createdAt: Number(row.created_at)
      }))
    });
  }

  const downloadMatch = path.match(/^\/api\/secure-drop\/download\/([a-f0-9-]{36})$/i);
  if (downloadMatch && method === "GET") {
    if (!await checkRateLimit(env, request, "secure-drop-download", 30)) {
      return json({ error: "RATE_LIMITED" }, 429);
    }
    const transferId = downloadMatch[1];
    const transfer = await env.DB.prepare(
      "SELECT object_key, stored_size_bytes, expires_at, month_key, download_count, status, user_id, recipient_user_id, storage_backend, key_envelope_json FROM secure_drop_transfers WHERE id=? AND recipient_user_id=?"
    ).bind(transferId, session.id).first();
    if (!transfer || transfer.month_key !== currentMonth || transfer.expires_at <= now ||
        transfer.status !== "ready") {
      return json({ error: "TRANSFER_EXPIRED_OR_NOT_FOUND" }, 404);
    }
    const [contactA, contactB] = transfer.user_id < transfer.recipient_user_id
      ? [transfer.user_id, transfer.recipient_user_id]
      : [transfer.recipient_user_id, transfer.user_id];
    const activeContact = await env.DB.prepare(
      "SELECT 1 AS ok FROM verified_contact_pairs WHERE user_a_id=? AND user_b_id=?"
    ).bind(contactA, contactB).first();
    if (!activeContact) return json({ error: "TRANSFER_EXPIRED_OR_NOT_FOUND" }, 404);
    const downloadRequestHeader = request.headers.get("X-SecureDrop-Download-Request") || "";
    if (downloadRequestHeader && !UUID_PATTERN.test(downloadRequestHeader)) {
      return json({ error: "DOWNLOAD_REQUEST_ID_INVALID" }, 400);
    }
    // Older clients without the header keep working with a server-generated
    // ID; they simply do not get retry idempotency.
    const downloadRequestId = downloadRequestHeader || crypto.randomUUID();
    const downloadCredits = secureDropCreditsForBytes(Number(transfer.stored_size_bytes));
    // Ensure the recipient has a current-month account before the atomic allowance/debit step.
    const recipientAccount = await ensureMonthlyAccount(env, session.id, currentMonth, now);
    if (!recipientAccount) return json({ error: "CREDIT_ACCOUNT_UNAVAILABLE" }, 503);
    let payloadBody;
    let payloadSize = Number(transfer.stored_size_bytes);
    if (transfer.storage_backend === "d1") {
      const chunks = await env.DB.prepare(
        "SELECT chunk_index, chunk_data, chunk_size_bytes, sha256 FROM secure_drop_file_chunks WHERE transfer_id=? ORDER BY chunk_index ASC"
      ).bind(transferId).all();
      const rows = chunks.results || [];
      const expectedCount = Math.ceil(payloadSize / D1_CHUNK_SIZE_BYTES);
      let total = 0;
      const assembled = new Uint8Array(payloadSize);
      let valid = rows.length === expectedCount;
      for (let i = 0; valid && i < rows.length; i += 1) {
        const row = rows[i];
        const data = row.chunk_data instanceof Uint8Array
          ? row.chunk_data
          : new Uint8Array(row.chunk_data);
        const expectedLength = Math.min(D1_CHUNK_SIZE_BYTES, payloadSize - total);
        if (Number(row.chunk_index) !== i || data.byteLength !== expectedLength ||
            Number(row.chunk_size_bytes) !== expectedLength ||
            await digestBytes(data) !== row.sha256) {
          valid = false;
          break;
        }
        assembled.set(data, total);
        total += data.byteLength;
      }
      let envelope = null;
      try { envelope = JSON.parse(transfer.key_envelope_json); } catch {}
      if (!valid || total !== payloadSize || !envelope ||
          await digestBytes(assembled) !== envelope.ciphertextSha256) {
        await env.DB.prepare(
          "UPDATE secure_drop_transfers SET status='deleting', updated_at=? WHERE id=? AND status='ready'"
        ).bind(now, transferId).run().catch(() => {});
        return json({ error: "STORED_FILE_INTEGRITY_MISMATCH" }, 503);
      }
      payloadBody = assembled;
    } else {
      if (!env.SECURE_DROP_R2) {
        return json({ error: "LEGACY_STORAGE_UNAVAILABLE", message: "この旧保存ファイルは現在取得できません。" }, 503);
      }
      const object = await env.SECURE_DROP_R2.get(transfer.object_key);
      if (!object) return json({ error: "FILE_NOT_FOUND" }, 404);
      if (Number(object.size) !== payloadSize) {
        await env.DB.prepare(
          "UPDATE secure_drop_transfers SET status='deleting', updated_at=? WHERE id=? AND status='ready'"
        ).bind(now, transferId).run().catch(() => {});
        return json({ error: "STORED_FILE_INTEGRITY_MISMATCH" }, 503);
      }
      payloadBody = object.body;
    }
    // A retry reuses the same request ID so it cannot consume a second download.
    const consumption = await consumeSecureDropDownload(env, {
      requestId: downloadRequestId,
      transferId,
      userId: session.id,
      month: currentMonth,
      credits: downloadCredits,
      now
    });
    if (consumption.conflict) return json({ error: "DOWNLOAD_REQUEST_ID_CONFLICT" }, 409);
    if (consumption.retryLimit) return json({ error: "DOWNLOAD_REQUEST_RETRY_LIMIT" }, 409);
    if (!consumption.ok) {
      const current = await env.DB.prepare(
        "SELECT download_count FROM secure_drop_transfers WHERE id=? AND recipient_user_id=? AND month_key=? AND status='ready'"
      ).bind(transferId, session.id, currentMonth).first();
      const account = await env.DB.prepare(
        "SELECT balance, christmas_balance, christmas_expires_at FROM secure_drop_credit_accounts WHERE user_id=? AND month_key=?"
      ).bind(session.id, currentMonth).first();
      const available = Number(account?.balance || 0) +
        (Number(account?.christmas_expires_at || 0) > now ? Number(account?.christmas_balance || 0) : 0);
      if (Number(current?.download_count || 0) >= DOWNLOAD_LIMIT && available < downloadCredits) {
        return json({ error: "INSUFFICIENT_CREDITS", required: downloadCredits, balance: available }, 402);
      }
      return json({ error: "TRANSFER_EXPIRED_OR_NOT_FOUND" }, 404);
    }
    return new Response(payloadBody, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(payloadSize),
        "Content-Disposition": 'attachment; filename="secure-drop-' + transferId + '.bin"',
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff"
      }
    });
  }

  if (path === "/api/secure-drop/preemptions/ack" && method === "POST") {
    let body;
    try { body = await request.json(); } catch { return json({ error: "INVALID_JSON" }, 400); }
    const ids = Array.isArray(body?.transferIds) ? body.transferIds : [];
    if (!ids.length || ids.length > 20 || ids.some((id) => typeof id !== "string" || !UUID_PATTERN.test(id))) {
      return json({ error: "INVALID_PREEMPTION_IDS" }, 400);
    }
    await env.DB.batch(ids.map((id) => env.DB.prepare(
      "UPDATE secure_drop_preempted_uploads SET acknowledged_at=? WHERE transfer_id=? AND user_id=? AND acknowledged_at IS NULL"
    ).bind(now, id, session.id)));
    return json({ acknowledged: true, count: ids.length });
  }

  if (path === "/api/secure-drop/files" && method === "POST") {
    if (!await checkRateLimit(env, request, "secure-drop-upload", 10)) {
      return json({ error: "RATE_LIMITED" }, 429);
    }
    // The original size is client-reported because the payload is end-to-end encrypted.
    // It is never used for quota or credit calculations; those use the exact received ciphertext bytes.
    const originalBytes = Number(request.headers.get("X-Secure-Drop-Original-Size"));
    const storedSizeHeader = request.headers.get("X-Secure-Drop-Stored-Size") || request.headers.get("Content-Length");
    const declaredStoredBytes = /^[1-9][0-9]{0,8}$/.test(storedSizeHeader || "")
      ? Number(storedSizeHeader)
      : NaN;
    const contentLengthHeader = request.headers.get("Content-Length");
    if (contentLengthHeader && contentLengthHeader !== storedSizeHeader) {
      return json({ error: "DECLARED_STORED_SIZE_MISMATCH" }, 400);
    }
    if (!Number.isSafeInteger(originalBytes) || originalBytes < 1 || originalBytes > MAX_ORIGINAL_BYTES) {
      return json({ error: "INVALID_REPORTED_ORIGINAL_SIZE", maxBytes: MAX_ORIGINAL_BYTES }, 400);
    }
    if (!Number.isSafeInteger(declaredStoredBytes) || declaredStoredBytes < 17 ||
        declaredStoredBytes > MAX_STORED_BYTES || !request.body) {
      return json({ error: "INVALID_STORED_FILE_SIZE", maxBytes: MAX_STORED_BYTES }, 413);
    }
    if (request.headers.get("X-Secure-Drop-Payload") !== "encrypted-v1") {
      return json({ error: "ENCRYPTED_PAYLOAD_REQUIRED" }, 400);
    }
    const uploadId = request.headers.get("X-Secure-Drop-Upload-Id") || "";
    if (!UUID_PATTERN.test(uploadId)) return json({ error: "UPLOAD_ID_REQUIRED" }, 400);
    const priority = request.headers.get("X-Secure-Drop-Priority") === "1" ? 1 : 0;
    const recipientId = request.headers.get("X-Secure-Drop-Recipient-Id") || "";
    const encodedEnvelope = request.headers.get("X-Secure-Drop-Key-Envelope") || "";
    let envelope;
    try {
      envelope = JSON.parse(new TextDecoder().decode(decodeBase64Url(encodedEnvelope)));
    } catch {
      return json({ error: "SECURE_DROP_KEY_ENVELOPE_INVALID" }, 400);
    }
    const recipient = await lookupRecipient(env, session.id, recipientId);
    if (!recipient) return json({ error: "SECURE_DROP_RECIPIENT_NOT_AUTHORIZED" }, 403);
    const [recipientFingerprint, senderSigningPublicKey] = await Promise.all([
      digest(recipient.identity_public_key),
      lookupSenderSigningKey(env, session.id)
    ]);
    if (!senderSigningPublicKey ||
        !validateSecureDropKeyEnvelope(envelope, recipientFingerprint, session.user_id, senderSigningPublicKey)) {
      return json({ error: "SECURE_DROP_KEY_ENVELOPE_INVALID" }, 400);
    }
    if (!await verifySecureDropKeyEnvelopeSignature(envelope)) {
      return json({ error: "SECURE_DROP_SENDER_SIGNATURE_INVALID" }, 400);
    }

    const credits = secureDropCreditsForBytes(
      declaredStoredBytes,
      priority ? PRIORITY_CREDIT_MULTIPLIER : 1
    );
    const envelopeJson = JSON.stringify(envelope);
    const existing = await env.DB.prepare(
      "SELECT id, recipient_user_id, original_size_bytes, stored_size_bytes, key_envelope_json, status, storage_backend, priority, month_key, download_count, expires_at FROM secure_drop_transfers WHERE id=? AND user_id=?"
    ).bind(uploadId, session.id).first();
    if (!existing) {
      const preemptedReservation = await env.DB.prepare(
        "SELECT 1 AS found FROM secure_drop_preempted_uploads WHERE transfer_id=? AND user_id=?"
      ).bind(uploadId, session.id).first();
      if (preemptedReservation) return json({ error: "UPLOAD_PREEMPTED" }, 409);
      const priorAttempt = await env.DB.prepare(
        "SELECT 1 AS found FROM secure_drop_credit_ledger WHERE id IN (?, ?) UNION ALL SELECT 1 AS found FROM christmas_credit_ledger WHERE id IN (?, ?) LIMIT 1"
      ).bind("debit:" + uploadId, "refund:" + uploadId, "upload:" + uploadId, "refund:" + uploadId).first();
      if (priorAttempt) return json({ error: "UPLOAD_ID_REUSED", message: "この予約IDは以前の送信で使用済みです。端末内の暗号化データから新しい予約で再送信します。" }, 409);
    }
    if (existing && (
      existing.recipient_user_id !== recipient.id ||
      Number(existing.original_size_bytes) !== originalBytes ||
      Number(existing.stored_size_bytes) !== declaredStoredBytes ||
      existing.key_envelope_json !== envelopeJson ||
      existing.storage_backend !== "d1" ||
      Number(existing.priority || 0) !== priority
    )) {
      return json({ error: "UPLOAD_ID_CONFLICT" }, 409);
    }
    if (existing?.status === "ready") {
      return json({
        created: true,
        alreadyComplete: true,
        id: uploadId,
        recipientUserId: recipient.user_id,
        downloadPath: "/api/secure-drop/download/" + uploadId,
        originalSizeBytes: originalBytes,
        originalSizeIsClientReported: true,
        storedSizeBytes: declaredStoredBytes,
        creditsConsumed: credits,
        downloadsRemaining: Math.max(0, DOWNLOAD_LIMIT - Number(existing.download_count || 0)),
        expiresAt: Number(existing.expires_at || Math.min(now + TRANSFER_TTL_MS, secureDropNextMonthStart(now)))
      }, 201);
    }
    if (existing && (existing.status !== "pending" || existing.month_key !== currentMonth)) {
      return json({ error: "UPLOAD_RESERVATION_UNAVAILABLE" }, 409);
    }
    if (existing?.status === "pending") {
      const renewed = await env.DB.prepare(
        "UPDATE secure_drop_transfers SET updated_at=? WHERE id=? AND user_id=? AND month_key=? AND status='pending' AND storage_backend='d1' RETURNING id"
      ).bind(now, uploadId, session.id, currentMonth).first();
      if (!renewed) {
        const preemptedReservation = await env.DB.prepare(
          "SELECT 1 AS found FROM secure_drop_preempted_uploads WHERE transfer_id=? AND user_id=?"
        ).bind(uploadId, session.id).first();
        return json({ error: preemptedReservation ? "UPLOAD_PREEMPTED" : "UPLOAD_RESERVATION_UNAVAILABLE" }, 409);
      }
    }
    if (!existing) {
      const account = await ensureMonthlyAccount(env, session.id, currentMonth, now);
      const available = Number(account?.balance || 0) +
        (Number(account?.christmas_expires_at || 0) > now ? Number(account?.christmas_balance || 0) : 0);
      if (!account || available < credits) {
        return json({ error: "INSUFFICIENT_CREDITS", required: credits, balance: available }, 402);
      }
    }

    const expiresAt = Math.min(now + TRANSFER_TTL_MS, secureDropNextMonthStart(now));
    const objectKey = "d1:" + uploadId;
    const tokenHash = await digest("disabled-secure-drop-token:" + uploadId);
    if (!existing) {
      let usedBytes = await getD1StorageUsedBytes(env);
      const capacityLimit = priority ? D1_STORAGE_CAPACITY_BYTES : D1_STORAGE_SOFT_LIMIT_BYTES;
      if (priority && usedBytes + declaredStoredBytes > D1_STORAGE_CAPACITY_BYTES) {
        const reclaimed = await preemptPendingUploads(env, declaredStoredBytes, now, session.id);
        if (!reclaimed) {
          return json({
            error: "SECURE_DROP_CAPACITY_REACHED",
            usedBytes,
            capacityBytes: D1_STORAGE_CAPACITY_BYTES
          }, 507);
        }
        usedBytes = await getD1StorageUsedBytes(env);
      }
      if (usedBytes + declaredStoredBytes > capacityLimit) {
        return json({
          error: priority ? "SECURE_DROP_CAPACITY_REACHED" : "SECURE_DROP_UPLOADS_PAUSED",
          usedBytes,
          capacityBytes: D1_STORAGE_CAPACITY_BYTES,
          softLimitBytes: D1_STORAGE_SOFT_LIMIT_BYTES
        }, 507);
      }
      let pendingCreated = false;
      try {
        pendingCreated = await createPendingTransfer(env, {
          transferId: uploadId,
          ownerId: session.id,
          recipientId: recipient.id,
          month: currentMonth,
          objectKey,
          tokenHash,
          originalBytes,
          storedBytes: declaredStoredBytes,
          envelopeJson,
          credits,
          now,
          expiresAt,
          priority,
          capacityLimit
        });
      } catch {
        return json({ error: "CREDIT_RESERVATION_FAILED" }, 503);
      }
      if (!pendingCreated) {
        const [refreshed, refreshedUsage] = await Promise.all([
          env.DB.prepare(
            "SELECT balance, christmas_balance, christmas_expires_at FROM secure_drop_credit_accounts WHERE user_id=? AND month_key=?"
          ).bind(session.id, currentMonth).first(),
          getD1StorageUsedBytes(env)
        ]);
        const refreshedAvailable = Number(refreshed?.balance || 0) +
          (Number(refreshed?.christmas_expires_at || 0) > now ? Number(refreshed?.christmas_balance || 0) : 0);
        if (refreshedAvailable < credits) {
          return json({ error: "INSUFFICIENT_CREDITS", required: credits, balance: refreshedAvailable }, 402);
        }
        return json({
          error: priority ? "SECURE_DROP_CAPACITY_REACHED" : "SECURE_DROP_UPLOADS_PAUSED",
          usedBytes: refreshedUsage,
          capacityBytes: D1_STORAGE_CAPACITY_BYTES,
          softLimitBytes: D1_STORAGE_SOFT_LIMIT_BYTES
        }, 507);
      }
    }

    let ciphertext;
    try {
      ciphertext = await readBodyBounded(
        request.body,
        declaredStoredBytes,
        declaredStoredBytes >= MAX_STORED_BYTES ? "STORED_SIZE_LIMIT_EXCEEDED" : "STORED_SIZE_MISMATCH"
      );
      if (ciphertext.byteLength !== declaredStoredBytes) throw new Error("STORED_SIZE_MISMATCH");
      if (await digestBytes(ciphertext) !== envelope.ciphertextSha256) {
        throw new Error("STORED_FILE_INTEGRITY_MISMATCH");
      }
    } catch (error) {
      const code = String(error?.message || error);
      if (code !== "UPLOAD_BODY_REQUIRED") {
        await abandonPendingTransfer(env, {
          id: uploadId,
          ownerId: session.id,
          month: currentMonth,
          objectKey,
          storageBackend: "d1"
        }, credits, Date.now());
      }
      if (code === "STORED_SIZE_LIMIT_EXCEEDED") {
        return json({ error: "STORED_FILE_TOO_LARGE", maxBytes: MAX_STORED_BYTES }, 413);
      }
      if (code === "STORED_SIZE_MISMATCH") return json({ error: "STORED_SIZE_MISMATCH" }, 400);
      if (code === "STORED_FILE_INTEGRITY_MISMATCH") return json({ error: code }, 400);
      return json({ error: "UPLOAD_BODY_INVALID" }, 400);
    }

    const statements = [];
    const chunkCount = Math.ceil(ciphertext.byteLength / D1_CHUNK_SIZE_BYTES);
    for (let index = 0; index < chunkCount; index += 1) {
      const start = index * D1_CHUNK_SIZE_BYTES;
      const data = ciphertext.slice(start, Math.min(ciphertext.byteLength, start + D1_CHUNK_SIZE_BYTES));
      const chunkHash = await digestBytes(data);
      statements.push(env.DB.prepare(
        "INSERT INTO secure_drop_file_chunks (transfer_id, chunk_index, chunk_data, chunk_size_bytes, sha256, created_at) SELECT ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM secure_drop_transfers WHERE id=? AND user_id=? AND month_key=? AND status='pending' AND storage_backend='d1')"
      ).bind(uploadId, index, data, data.byteLength, chunkHash, now, uploadId, session.id, currentMonth));
    }
    statements.push(env.DB.prepare(
      "UPDATE secure_drop_transfers SET status='ready', stored_size_bytes=?, updated_at=? WHERE id=? AND user_id=? AND month_key=? AND status='pending' AND storage_backend='d1' AND (SELECT COUNT(*) FROM secure_drop_file_chunks WHERE transfer_id=?)=? AND (SELECT COALESCE(SUM(chunk_size_bytes),0) FROM secure_drop_file_chunks WHERE transfer_id=?)=? AND (SELECT MIN(chunk_index) FROM secure_drop_file_chunks WHERE transfer_id=?)=0 AND (SELECT MAX(chunk_index) FROM secure_drop_file_chunks WHERE transfer_id=?)=?"
    ).bind(declaredStoredBytes, Date.now(), uploadId, session.id, currentMonth, uploadId, chunkCount, uploadId, declaredStoredBytes, uploadId, uploadId, chunkCount - 1));

    let storedResults;
    try {
      storedResults = await env.DB.batch(statements);
    } catch {
      return json({ error: "UPLOAD_STORAGE_FAILED", message: "D1への暗号化データ保存に失敗しました。暗号化データは送信端末に保持してください。" }, 503);
    }
    if (Number(storedResults?.[storedResults.length - 1]?.meta?.changes || 0) !== 1) {
      const current = await env.DB.prepare(
        "SELECT status FROM secure_drop_transfers WHERE id=? AND user_id=?"
      ).bind(uploadId, session.id).first();
      if (!current) return json({ error: "UPLOAD_PREEMPTED", message: "優先容量確保のため、このアップロード予約は取り消されました。端末内の保留データから再送信できます。" }, 409);
      if (current.status !== "ready") {
        return json({ error: "UPLOAD_FINALIZATION_PENDING", message: "保存完了を確認できませんでした。端末内データを保持して再送信してください。" }, 503);
      }
    }

    return json({
      created: true,
      id: uploadId,
      recipientUserId: recipient.user_id,
      downloadPath: "/api/secure-drop/download/" + uploadId,
      originalSizeBytes: originalBytes,
      originalSizeIsClientReported: true,
      storedSizeBytes: declaredStoredBytes,
      creditsConsumed: credits,
      downloadsRemaining: DOWNLOAD_LIMIT,
      expiresAt
    }, 201);
  }

  const deleteMatch = path.match(/^\/api\/secure-drop\/files\/([a-f0-9-]{36})$/i);
  if (deleteMatch && method === "DELETE") {
    const transferId = deleteMatch[1];
    const row = await env.DB.prepare(
      "SELECT object_key, storage_backend FROM secure_drop_transfers WHERE id=? AND user_id=? AND month_key=? AND status IN ('ready','deleting')"
    ).bind(transferId, session.id, currentMonth).first();
    if (!row) return json({ error: "TRANSFER_NOT_FOUND" }, 404);
    await env.DB.prepare(
      "UPDATE secure_drop_transfers SET status='deleting', updated_at=? WHERE id=? AND user_id=? AND month_key=?"
    ).bind(now, transferId, session.id, currentMonth).run();
    const verified = await verifyAndFinalizeDeletion(env, transferId, row.object_key, now, "user_delete", row.storage_backend);
    if (!verified) {
      return json({
        deleted: false,
        status: "verifying",
        error: "DELETE_PENDING",
        message: "削除要求を受け付けました。実際の削除を確認できるまで再試行します。"
      }, 202);
    }
    return json({ deleted: true, verified: true });
  }

  return json({ error: "NOT_FOUND" }, 404);
}

export async function runSecureDropMaintenance(env, now = Date.now()) {
  const current = secureDropMonthKey(now);
  try {
    await expireChristmasCredits(env, now);
    if (env.SECURE_DROP_R2) await processDeletionJobs(env, now);
    const chunksReconciled = await reconcileD1ChunkStorage(env, now);
    if (!chunksReconciled) return { month: current, status: "retry_pending" };
    await cleanupStaleTransfers(env, now);
    if (!env.SECURE_DROP_R2) {
      const completed = await purgeOldMonthD1Only(env, now);
      return { month: current, status: completed ? "ok" : "more_pending" };
    }
    const completed = await purgeOldMonthObjects(env, now);
    return { month: current, status: completed ? "ok" : "more_pending" };
  } catch {
    // Never log file keys, bearer material, or user identifiers. The next cron tick retries.
    return { month: current, status: "retry_pending" };
  }
}

export const SECURE_DROP_LIMITS = Object.freeze({
  maxOriginalBytes: MAX_ORIGINAL_BYTES,
  maxStoredBytes: MAX_STORED_BYTES,
  storageCapacityBytes: D1_STORAGE_CAPACITY_BYTES,
  storageSoftLimitBytes: D1_STORAGE_SOFT_LIMIT_BYTES,
  chunkSizeBytes: D1_CHUNK_SIZE_BYTES,
  priorityCreditMultiplier: PRIORITY_CREDIT_MULTIPLIER,
  monthlyCredits: MONTHLY_CREDITS,
  downloadLimit: DOWNLOAD_LIMIT,
  transferTtlMs: TRANSFER_TTL_MS
});
