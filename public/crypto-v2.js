import { createDeviceVaultRecord, unlockDeviceVaultRecord } from "./device-vault.js";
import initFsKeyPruner, { advance_inbound_megolm_session } from "./pkg/securechat_fs_key_pruner.js";
import {
  initAsync,
  OlmMachine,
  UserId,
  DeviceId,
  DeviceKeyId,
  RoomId,
  RequestType,
  DeviceLists,
  EncryptionSettings,
  EncryptionAlgorithm,
  CollectStrategy,
  RoomSettings,
  DecryptionSettings,
  TrustRequirement,
  LocalTrust
} from "@matrix-org/matrix-sdk-crypto-wasm";

const MATRIX_SERVER = "securechat.invalid";
const VAULT_DB = "securechat-crypto-v2-vault";
const VAULT_STORE = "devices";
const REPLAY_STORE = "replayed-events";
const ROOM_SESSION_STORE = "room-key-share-metadata";
const REVOCATION_EPOCH_STORE = "revocation-epochs";
const PENDING_ROOM_SHARE_STORE = "pending-room-key-shares";
const OPERATION_CHAIN_STORE = "operation-chains";
const LOCAL_HISTORY_STORE = "local-decrypted-history";
const LOCAL_HISTORY_RETENTION_MS = 60 * 60 * 1000;
const DEVICE_HEADER = "X-SecureChat-Device";
const DEVICE_TOKEN_HEADER = "X-SecureChat-Device-Token";
// One Megolm session per message: session keys are delivered through the Olm Double Ratchet.
// Never reuse a group ratchet for a second message; a Megolm-key compromise is limited to one message.
const machines = new Map();
const deviceAuthContexts = new Map();
const deviceAuthTokens = new Map();

if (typeof BroadcastChannel === "function") {
  const revocationChannel = new BroadcastChannel("securechat-crypto-revocation");
  revocationChannel.addEventListener("message", event => {
    const userId = String(event.data?.userId || "").toLowerCase();
    if (!userId || event.data?.type !== "device-revoked") return;
    void syncCryptoV2(userId).catch(() => {
      // The server-side epoch gate remains authoritative if this tab is
      // suspended or its local crypto machine is not initialized yet.
    });
  });
}
const initializers = new Map();
const roomLocks = new Map();
const syncLocks = new Map();
const machineLocks = new Map();
const deviceOwnership = new Map();
let fsKeyPrunerInitialization = null;

function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(value) {
  return Uint8Array.from(atob(value), char => char.charCodeAt(0));
}

function fromBase64Url(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw cryptoError("CRYPTO_LOCAL_HISTORY_KEY_INVALID", "端末内履歴鍵の形式が不正です。");
  }
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  return fromBase64(normalized + "=".repeat((4 - normalized.length % 4) % 4));
}

function toBase64Url(bytes) {
  return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function deriveDeviceAuthToken(storePassphrase, userId, deviceId) {
  const material = new TextEncoder().encode("SecureChat device-auth derivation v1\\n" + userId + "\\n" + deviceId + "\\n" + storePassphrase);
  return crypto.subtle.digest("SHA-256", material).then(digest => toBase64Url(new Uint8Array(digest)));
}

async function signDeviceAuthToken(machine, matrixUserIdValue, userId, deviceId, token) {
  const message = "SecureChat device-auth v1\\n" + userId + "\\n" + deviceId + "\\n" + token;
  const signatures = await machine.sign(message);
  try {
    const signature = signatures.getSignature(new UserId(matrixUserIdValue), new DeviceKeyId("ed25519:" + deviceId));
    if (!signature) throw cryptoError("CRYPTO_DEVICE_AUTH_SIGNATURE_MISSING", "この端末の署名鍵を取得できません。");
    return signature.toBase64();
  } finally { signatures.free?.(); }
}

async function registerDeviceAuthToken(context) {
  return api("/api/crypto/devices/auth-token", {
    deviceId: context.deviceId,
    deviceAuthToken: context.deviceAuthToken,
    method: "POST",
    body: {
      device_auth_signature: context.deviceAuthSignature
    }
  });
}
async function recoverDeviceApproval(context) {
  try {
    return await api("/api/crypto/devices/recovery-approve", {
      deviceId: context.deviceId,
      method: "POST",
      body: {}
    });
  } catch (error) {
    if (error.code === "CRYPTO_DEVICE_NOT_FOUND") return null;
    throw error;
  }
}

function matrixUserId(userId) {
  return "@" + userId + ":" + MATRIX_SERVER;
}

function parseMatrixUserId(value) {
  const match = typeof value === "string" && value.match(/^@([a-z0-9_]{3,32}):securechat\.invalid$/);
  if (!match) throw cryptoError("CRYPTO_USER_ID_INVALID", "暗号化ユーザーIDを確認できません。");
  return match[1];
}

function cryptoError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function openVault() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(VAULT_DB, 8);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(VAULT_STORE)) {
        request.result.createObjectStore(VAULT_STORE, { keyPath: "userId" });
      }
      if (!request.result.objectStoreNames.contains(REPLAY_STORE)) {
        request.result.createObjectStore(REPLAY_STORE, { keyPath: "fingerprint" });
      }
      if (!request.result.objectStoreNames.contains(ROOM_SESSION_STORE)) {
        request.result.createObjectStore(ROOM_SESSION_STORE, { keyPath: "requestId" });
      }
      if (!request.result.objectStoreNames.contains(REVOCATION_EPOCH_STORE)) {
        request.result.createObjectStore(REVOCATION_EPOCH_STORE, { keyPath: "conversationId" });
      }
      if (!request.result.objectStoreNames.contains(PENDING_ROOM_SHARE_STORE)) {
        request.result.createObjectStore(PENDING_ROOM_SHARE_STORE, { keyPath: "userId" });
      }
      if (!request.result.objectStoreNames.contains(OPERATION_CHAIN_STORE)) {
        request.result.createObjectStore(OPERATION_CHAIN_STORE, { keyPath: "userId" });
      }
      const historyStore = request.result.objectStoreNames.contains(LOCAL_HISTORY_STORE)
        ? request.transaction.objectStore(LOCAL_HISTORY_STORE)
        : request.result.createObjectStore(LOCAL_HISTORY_STORE, { keyPath: "cacheKey" });
      if (!historyStore.indexNames.contains("createdAt")) {
        historyStore.createIndex("createdAt", "createdAt", { unique: false });
      }
      if (!historyStore.indexNames.contains("expiresAt")) {
        historyStore.createIndex("expiresAt", "expiresAt", { unique: false });
      }
      if (!historyStore.indexNames.contains("pruningPending")) {
        historyStore.createIndex("pruningPending", "pruningPending", { unique: false });
      }
    };
    request.onsuccess = () => {
      request.result.onversionchange = () => request.result.close();
      resolve(request.result);
    };
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(cryptoError(
      "CRYPTO_LOCAL_HISTORY_DATABASE_BLOCKED",
      "端末内履歴データベースを更新できません。他のSecureChatタブを閉じて再読み込みしてください。"
    ));
  });
}

async function putVaultRecord(storeName, record) {
  const db = await openVault();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, "readwrite");
      tx.objectStore(storeName).put(record);
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error || new Error("CRYPTO_VAULT_WRITE_FAILED"));
      tx.onabort = () => reject(tx.error || new Error("CRYPTO_VAULT_WRITE_ABORTED"));
    });
  } finally { db.close(); }
}

async function getVaultRecord(storeName, key) {
  const db = await openVault();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, "readonly");
      const request = tx.objectStore(storeName).get(key);
      request.onsuccess = () => resolve(request.result || null);
      request.onerror = () => reject(request.error || new Error("CRYPTO_VAULT_READ_FAILED"));
    });
  } finally { db.close(); }
}

async function deleteVaultRecord(storeName, key) {
  const db = await openVault();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(storeName, "readwrite");
      tx.objectStore(storeName).delete(key);
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error || new Error("CRYPTO_VAULT_DELETE_FAILED"));
      tx.onabort = () => reject(tx.error || new Error("CRYPTO_VAULT_DELETE_ABORTED"));
    });
  } finally { db.close(); }
}

function readVarint(bytes, state, end) {
  let value = 0;
  for (let index = 0; index < 5; index++) {
    if (state.offset >= end) throw cryptoError("CRYPTO_MEGOLM_CIPHERTEXT_INVALID", "Megolm暗号文の長さ情報が不正です。");
    const byte = bytes[state.offset++];
    if (index === 4 && (byte & 0xf0) !== 0) {
      throw cryptoError("CRYPTO_MEGOLM_CIPHERTEXT_INVALID", "Megolmメッセージ番号が範囲外です。");
    }
    value |= (byte & 0x7f) << (index * 7);
    if ((byte & 0x80) === 0) return value >>> 0;
  }
  throw cryptoError("CRYPTO_MEGOLM_CIPHERTEXT_INVALID", "Megolm暗号文の可変長整数が不正です。");
}

export function readMegolmMessageIndex(ciphertext) {
  if (typeof ciphertext !== "string" || ciphertext.length < 16 || ciphertext.length > 12000 ||
      !/^[A-Za-z0-9+/_=-]+$/.test(ciphertext) || ciphertext.length % 4 === 1) {
    throw cryptoError("CRYPTO_MEGOLM_CIPHERTEXT_INVALID", "Megolm暗号文のBase64形式が不正です。");
  }
  const normalized = ciphertext.replace(/-/g, "+").replace(/_/g, "/");
  let bytes;
  try {
    bytes = fromBase64(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  } catch {
    throw cryptoError("CRYPTO_MEGOLM_CIPHERTEXT_INVALID", "Megolm暗号文を読み取れません。");
  }
  const version = bytes[0];
  const suffixLength = version === 3 ? 72 : version === 4 ? 96 : 0;
  if (!suffixLength || bytes.length <= suffixLength + 2) {
    throw cryptoError("CRYPTO_MEGOLM_CIPHERTEXT_INVALID", "未対応または短すぎるMegolm暗号文です。");
  }
  const payloadEnd = bytes.length - suffixLength;
  const state = { offset: 1 };
  if (bytes[state.offset++] !== 0x08) {
    throw cryptoError("CRYPTO_MEGOLM_CIPHERTEXT_INVALID", "Megolmメッセージ番号フィールドがありません。");
  }
  const messageIndex = readVarint(bytes, state, payloadEnd);
  if (bytes[state.offset++] !== 0x12) {
    throw cryptoError("CRYPTO_MEGOLM_CIPHERTEXT_INVALID", "Megolm暗号本文フィールドがありません。");
  }
  const cipherLength = readVarint(bytes, state, payloadEnd);
  if (cipherLength < 1 || state.offset + cipherLength !== payloadEnd) {
    throw cryptoError("CRYPTO_MEGOLM_CIPHERTEXT_INVALID", "Megolm暗号文のペイロード長が一致しません。");
  }
  return messageIndex;
}

async function ensureFsKeyPruner() {
  if (!fsKeyPrunerInitialization) fsKeyPrunerInitialization = initFsKeyPruner();
  try {
    await fsKeyPrunerInitialization;
  } catch {
    fsKeyPrunerInitialization = null;
    throw cryptoError(
      "CRYPTO_FS_KEY_PRUNER_UNAVAILABLE",
      "前方秘匿性の鍵消去モジュールを読み込めません。安全のため暗号化セッションを継続できません。"
    );
  }
}

async function localHistoryCryptoKey(context) {
  if (!context.storePassphrase || !context.deviceId) {
    throw cryptoError("CRYPTO_LOCAL_HISTORY_KEY_UNAVAILABLE", "端末内履歴の暗号鍵を取得できません。");
  }
  if (!context.localHistoryCryptoKeyPromise) {
    context.localHistoryCryptoKeyPromise = (async () => {
      const materialBytes = fromBase64Url(context.storePassphrase);
      if (materialBytes.byteLength !== 32) {
        throw cryptoError("CRYPTO_LOCAL_HISTORY_KEY_INVALID", "端末内履歴の鍵素材の長さが不正です。");
      }
      const material = await crypto.subtle.importKey("raw", materialBytes, "HKDF", false, ["deriveKey"]);
      return crypto.subtle.deriveKey(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: new TextEncoder().encode("SecureChat local history cache v1"),
          info: new TextEncoder().encode(context.userId + "\n" + context.deviceId)
        },
        material,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );
    })();
  }
  try {
    return await context.localHistoryCryptoKeyPromise;
  } catch (error) {
    context.localHistoryCryptoKeyPromise = null;
    throw error;
  }
}

function expectedHistoryPruneDirection(context, senderUserId, senderDeviceId, encryptedEvent) {
  const messageIndex = readMegolmMessageIndex(encryptedEvent?.ciphertext);
  if (messageIndex !== 0) return null;
  return senderUserId === context.matrixUserId && senderDeviceId === context.deviceId
    ? "outbound"
    : "inbound";
}

async function localHistoryIdentity(context, conversationId, senderUserId, senderDeviceId, encryptedEvent) {
  if (encryptedEvent?.algorithm !== "m.megolm.v1.aes-sha2" ||
      typeof encryptedEvent.ciphertext !== "string" ||
      typeof encryptedEvent.session_id !== "string" ||
      typeof encryptedEvent.sender_key !== "string" ||
      typeof encryptedEvent.device_id !== "string") {
    throw cryptoError("CRYPTO_LOCAL_HISTORY_ENVELOPE_INVALID", "端末内履歴へ保存する暗号化メッセージが不正です。");
  }
  if (!context.matrixUserId || !context.deviceId) {
    throw cryptoError("CRYPTO_LOCAL_HISTORY_CONTEXT_INVALID", "端末内履歴の所有者を確認できません。");
  }
  const envelope = JSON.stringify({
    algorithm: encryptedEvent.algorithm,
    session_id: encryptedEvent.session_id,
    sender_key: encryptedEvent.sender_key,
    device_id: encryptedEvent.device_id,
    ciphertext: encryptedEvent.ciphertext
  });
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(envelope));
  const envelopeDigest = toBase64Url(new Uint8Array(digest));
  const pruneDirection = expectedHistoryPruneDirection(context, senderUserId, senderDeviceId, encryptedEvent);
  const aad = JSON.stringify({
    version: 1,
    userId: context.userId,
    deviceId: context.deviceId,
    conversationId,
    senderUserId,
    senderDeviceId,
    pruneDirection,
    envelopeDigest
  });
  const keyDigest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(aad));
  return { cacheKey: toBase64Url(new Uint8Array(keyDigest)), aad, envelopeDigest, pruneDirection };
}

async function purgeExpiredLocalHistory() {
  const db = await openVault();
  try {
    await new Promise((resolve, reject) => {
      const transaction = db.transaction(LOCAL_HISTORY_STORE, "readwrite");
      const store = transaction.objectStore(LOCAL_HISTORY_STORE);
      const request = store.index("expiresAt").openCursor(IDBKeyRange.upperBound(Date.now()));
      request.onsuccess = () => {
        const cursor = request.result;
        if (!cursor) return;
        // Never discard the only durable retry marker until the corresponding
        // inbound Megolm key has actually been advanced.
        if (cursor.value.pruningPending !== true) cursor.delete();
        cursor.continue();
      };
      request.onerror = () => transaction.abort();
      transaction.oncomplete = resolve;
      transaction.onabort = () => reject(transaction.error || new Error("CRYPTO_LOCAL_HISTORY_PURGE_FAILED"));
      transaction.onerror = () => reject(transaction.error || new Error("CRYPTO_LOCAL_HISTORY_PURGE_FAILED"));
    });
  } finally {
    db.close();
  }
}

async function saveLocalHistoryMessage(context, conversationId, senderUserId, senderDeviceId, encryptedEvent, body, pruneDirection, expiresAt) {
  const identity = await localHistoryIdentity(context, conversationId, senderUserId, senderDeviceId, encryptedEvent);
  if (pruneDirection !== identity.pruneDirection) {
    throw cryptoError("CRYPTO_LOCAL_HISTORY_PRUNE_DIRECTION_MISMATCH", "端末内履歴の鍵消去方向が暗号メッセージと一致しません。");
  }
  const recordExpiry = normalizedHistoryExpiry(expiresAt);
  const authenticatedAad = JSON.stringify({ ...JSON.parse(identity.aad), expiresAt: recordExpiry });
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode(authenticatedAad), tagLength: 128 },
    await localHistoryCryptoKey(context),
    new TextEncoder().encode(body)
  );
  const record = {
    ...identity,
    aad: authenticatedAad,
    userId: context.userId,
    deviceId: context.deviceId,
    conversationId,
    senderUserId,
    senderDeviceId,
    sessionId: encryptedEvent.session_id,
    pruningPending: Boolean(pruneDirection),
    nonce: toBase64(nonce),
    encryptedBody: toBase64(new Uint8Array(encrypted)),
    createdAt: Date.now(),
    expiresAt: recordExpiry
  };
  await putVaultRecord(LOCAL_HISTORY_STORE, record);
  await purgeExpiredLocalHistory();
  return record;
}

async function loadLocalHistoryMessage(context, conversationId, senderUserId, senderDeviceId, encryptedEvent) {
  const identity = await localHistoryIdentity(context, conversationId, senderUserId, senderDeviceId, encryptedEvent);
  const record = await getVaultRecord(LOCAL_HISTORY_STORE, identity.cacheKey);
  if (!record) return null;
  const authenticatedAad = JSON.stringify({ ...JSON.parse(identity.aad), expiresAt: record.expiresAt });
  if (record.aad !== authenticatedAad || record.userId !== context.userId ||
      record.deviceId !== context.deviceId || record.conversationId !== conversationId ||
      record.senderUserId !== senderUserId || record.senderDeviceId !== senderDeviceId ||
      record.sessionId !== encryptedEvent.session_id ||
      record.pruneDirection !== identity.pruneDirection ||
      typeof record.expiresAt !== "number" || !Number.isFinite(record.expiresAt) ||
      typeof record.nonce !== "string" || typeof record.encryptedBody !== "string") {
    throw cryptoError("CRYPTO_LOCAL_HISTORY_INTEGRITY_FAILED", "端末内履歴の関連情報が一致しません。");
  }
  if (record.expiresAt <= Date.now()) return null;
  try {
    const plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: fromBase64(record.nonce),
        additionalData: new TextEncoder().encode(authenticatedAad),
        tagLength: 128
      },
      await localHistoryCryptoKey(context),
      fromBase64(record.encryptedBody)
    );
    return { body: new TextDecoder().decode(plaintext), record };
  } catch {
    throw cryptoError("CRYPTO_LOCAL_HISTORY_DECRYPT_FAILED", "端末内履歴を復号できません。履歴データが破損している可能性があります。");
  }
}

async function markLocalHistoryPruneComplete(record) {
  await putVaultRecord(LOCAL_HISTORY_STORE, { ...record, pruningPending: false, prunedAt: Date.now() });
}

async function getLocalHistoryRecords() {
  const db = await openVault();
  try {
    return await new Promise((resolve, reject) => {
      const transaction = db.transaction(LOCAL_HISTORY_STORE, "readonly");
      const request = transaction.objectStore(LOCAL_HISTORY_STORE).index("pruningPending").getAll(IDBKeyRange.only(true));
      request.onsuccess = () => resolve(request.result || []);
      request.onerror = () => reject(request.error || new Error("CRYPTO_LOCAL_HISTORY_READ_FAILED"));
      transaction.onabort = () => reject(transaction.error || new Error("CRYPTO_LOCAL_HISTORY_READ_FAILED"));
      transaction.onerror = () => reject(transaction.error || new Error("CRYPTO_LOCAL_HISTORY_READ_FAILED"));
    });
  } finally {
    db.close();
  }
}

async function retireMegolmSession(context, conversationId, sessionId, direction) {
  const currentMachine = context.machine;
  if (!currentMachine || !context.storeName || !context.storePassphrase) {
    throw cryptoError("CRYPTO_FS_MACHINE_UNAVAILABLE", "前方秘匿性の鍵を消去するための端末暗号ストアがありません。");
  }
  const room = roomId(conversationId);
  let operationError = null;
  let machineClosed = false;
  try {
    if (direction === "outbound") await currentMachine.invalidateGroupSession(room);
    currentMachine.close();
    context.machine = null;
    machineClosed = true;
    await ensureFsKeyPruner();
    const advanced = await advance_inbound_megolm_session(
      context.storeName, context.storePassphrase, room.toString(), sessionId, 1
    );
    if (direction === "inbound" && advanced !== true) {
      throw cryptoError("CRYPTO_FS_INBOUND_SESSION_MISSING", "受信したMegolm鍵を安全に前進できませんでした。");
    }
  } catch (error) {
    operationError = error;
  } finally {
    if (machineClosed) {
      try {
        context.machine = await OlmMachine.initialize(
          new UserId(context.matrixUserId),
          new DeviceId(context.deviceId),
          context.storeName,
          context.storePassphrase
        );
      } catch {
        context.machine = null;
        operationError = cryptoError(
          "CRYPTO_FS_MACHINE_REOPEN_FAILED",
          "鍵の前進処理後に暗号ストアを再起動できません。再読み込みするまで暗号化を停止します。"
        );
      }
    } else {
      context.machine = currentMachine;
    }
    room.free();
  }
  if (operationError) throw operationError;
}

async function recoverPendingLocalHistoryPrunes(context) {
  const records = await getLocalHistoryRecords();
  for (const record of records) {
    if (record.userId !== context.userId || record.deviceId !== context.deviceId || record.pruningPending !== true) continue;
    await retireMegolmSession(context, record.conversationId, record.sessionId, record.pruneDirection);
    await markLocalHistoryPruneComplete(record);
  }
}


async function createDeviceVault(userId) {
  const deviceId = "SC_" + crypto.randomUUID().replace(/-/g, "").slice(0, 32);
  const storePassphrase = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const candidate = await createDeviceVaultRecord(userId, deviceId, storePassphrase);

  // IndexedDB readwrite transactions serialize across tabs on the same origin.
  // Preserve an existing device ID and passphrase so the encrypted Olm store
  // and its ratchet state remain addressable during the v1 -> v2 vault upgrade.
  const db = await openVault();
  const record = await new Promise((resolve, reject) => {
    const transaction = db.transaction(VAULT_STORE, "readwrite");
    const store = transaction.objectStore(VAULT_STORE);
    let selected = null;
    const request = store.get(userId);
    request.onsuccess = () => {
      selected = request.result || candidate;
      if (!request.result) store.add(candidate);
    };
    request.onerror = () => transaction.abort();
    transaction.oncomplete = () => resolve(selected);
    transaction.onerror = () => reject(transaction.error || new Error("CRYPTO_VAULT_TRANSACTION_FAILED"));
    transaction.onabort = () => reject(transaction.error || new Error("CRYPTO_VAULT_TRANSACTION_ABORTED"));
  }).finally(() => db.close());

  const unlocked = await unlockDeviceVaultRecord(record, userId);
  if (!record?.deviceId || !unlocked.storePassphrase) {
    throw cryptoError("CRYPTO_VAULT_CORRUPT", "この端末の暗号鍵保管領域が破損しています。復旧操作なしに削除しないでください。");
  }
  if (unlocked.upgradedRecord) {
    const upgradeDb = await openVault();
    try {
      await new Promise((resolve, reject) => {
        const transaction = upgradeDb.transaction(VAULT_STORE, "readwrite");
        const store = transaction.objectStore(VAULT_STORE);
        const request = store.get(userId);
        request.onsuccess = () => {
          const current = request.result;
          if (!current || current.deviceId !== record.deviceId) {
            transaction.abort();
            return;
          }
          store.put(unlocked.upgradedRecord);
        };
        request.onerror = () => transaction.abort();
        transaction.oncomplete = resolve;
        transaction.onerror = () => reject(transaction.error || new Error("CRYPTO_VAULT_UPGRADE_FAILED"));
        transaction.onabort = () => reject(transaction.error || new Error("CRYPTO_VAULT_UPGRADE_ABORTED"));
      });
    } finally {
      upgradeDb.close();
    }
  }
  return {
    deviceId: record.deviceId,
    storePassphrase: unlocked.storePassphrase,
    storeName: "securechat-olm-v2-" + userId + "-" + record.deviceId
  };
}

async function api(path, { deviceId, deviceAuthToken, method = "GET", body } = {}) {
  const response = await fetch(path, {
    method,
    credentials: "same-origin",
    cache: "no-store",
    headers: {
      Accept: "application/json",
      ...(body ? { "Content-Type": "application/json" } : {}),
      ...(deviceId ? { [DEVICE_HEADER]: deviceId } : {}),
      ...((deviceAuthToken || deviceAuthTokens.get(deviceId)) ? { [DEVICE_TOKEN_HEADER]: deviceAuthToken || deviceAuthTokens.get(deviceId) } : {})
    },
    ...(body ? { body: JSON.stringify(body) } : {})
  });
  const data = response.status === 204 ? {} : await response.json().catch(() => ({}));
  if (!response.ok) {
    const code = typeof data.error === "string" && /^[A-Z][A-Z0-9_]{1,63}$/.test(data.error)
      ? data.error : "CRYPTO_HTTP_" + response.status;
    throw cryptoError(code, data.message || "暗号化サービスとの通信に失敗しました。");
  }
  return data;
}

async function getOrCreateOperationChain(context) {
  if (context.operationChain?.required !== true ||
      typeof context.operationChain.serverId !== "string" ||
      !context.operationChain.serverId) {
    throw cryptoError("CRYPTO_OPERATION_CHAIN_NOT_CONFIGURED", "サーバーの操作チェーン設定を確認できません。");
  }

  const db = await openVault();
  let record = null;
  try {
    await new Promise((resolve, reject) => {
      const transaction = db.transaction(OPERATION_CHAIN_STORE, "readwrite");
      const store = transaction.objectStore(OPERATION_CHAIN_STORE);
      const lookup = store.get(context.userId);
      lookup.onsuccess = () => {
        const current = lookup.result;
        if (current && current.deviceId === context.deviceId &&
            typeof current.chainId === "string" &&
            typeof current.initialHeadHash === "string") {
          record = current;
          return;
        }
        record = {
          userId: context.userId,
          deviceId: context.deviceId,
          chainId: crypto.randomUUID().replace(/-/g, ""),
          initialHeadHash: toBase64Url(crypto.getRandomValues(new Uint8Array(32))),
          createdAt: Date.now()
        };
        store.put(record);
      };
      lookup.onerror = () => reject(lookup.error || new Error("CRYPTO_OPERATION_CHAIN_STORE_FAILED"));
      transaction.oncomplete = resolve;
      transaction.onerror = () => reject(transaction.error || new Error("CRYPTO_OPERATION_CHAIN_STORE_FAILED"));
      transaction.onabort = () => reject(transaction.error || new Error("CRYPTO_OPERATION_CHAIN_STORE_ABORTED"));
    });
  } finally {
    db.close();
  }

  // Idempotent server initialization also handles another tab completing the
  // same IndexedDB-created chain first.
  await api("/api/crypto/operation-chains", {
    deviceId: context.deviceId,
    method: "POST",
    body: { chain_id: record.chainId, initial_head_hash: record.initialHeadHash }
  });
  return record;
}

function canonicalOperationString(op) {
  return JSON.stringify([
    "SecureChat crypto operation chain:v1",
    op.server_id,
    op.chain_id,
    op.generation,
    op.index,
    op.prev_hash,
    op.nonce,
    op.operation_type,
    op.conversation_id,
    op.conversation_epoch,
    op.session_id,
    op.session_key_commitment
  ]);
}

async function operationHashForClient(op) {
  const material = "SecureChat crypto operation hash:v1\\0" + canonicalOperationString(op);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(material));
  return toBase64Url(new Uint8Array(digest));
}

async function signOperation(context, op) {
  const signatures = await context.machine.sign(canonicalOperationString(op));
  try {
    const signature = signatures.getSignature(
      new UserId(context.matrixUserId),
      new DeviceKeyId("ed25519:" + context.deviceId)
    );
    if (!signature) throw cryptoError("CRYPTO_OPERATION_SIGNATURE_MISSING", "端末署名鍵を取得できません。");
    return toBase64Url(fromBase64(signature.toBase64()));
  } finally {
    signatures.free?.();
  }
}

async function registerOperationChainSession(context, conversationId, expectedEpoch, encryptedEvent) {
  const chain = await getOrCreateOperationChain(context);
  const envelopeMaterial = JSON.stringify(encryptedEvent);
  const envelopeDigest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(envelopeMaterial));
  const sessionCommitment = toBase64Url(new Uint8Array(envelopeDigest));

  for (let attempt = 0; attempt < 4; attempt += 1) {
    const state = await api("/api/crypto/operation-chains/" + encodeURIComponent(chain.chainId), {
      deviceId: context.deviceId
    });
    if (state.status !== "active") {
      throw cryptoError("CHAIN_NOT_ACTIVE", "端末の操作チェーンが有効ではありません。");
    }
    const op = {
      server_id: context.operationChain.serverId,
      chain_id: chain.chainId,
      generation: Number(state.generation),
      index: Number(state.headIndex) + 1,
      prev_hash: state.headHash,
      nonce: toBase64Url(crypto.getRandomValues(new Uint8Array(32))),
      operation_type: "megolm-session-register",
      conversation_id: conversationId,
      conversation_epoch: expectedEpoch,
      session_id: encryptedEvent.session_id,
      // This currently commits to the exact encrypted event envelope, not to
      // the secret Megolm key itself. It detects envelope substitution but is
      // not a proof that a malicious client generated a fresh Megolm key.
      session_key_commitment: sessionCommitment
    };
    const signature = await signOperation(context, op);
    const localOperationHash = await operationHashForClient(op);
    try {
      const accepted = await api(
        "/api/crypto/operation-chains/" + encodeURIComponent(chain.chainId) + "/operations",
        { deviceId: context.deviceId, method: "POST", body: { operation: op, signature } }
      );
      return accepted.headHash || localOperationHash;
    } catch (error) {
      if (error.code !== "CHAIN_HEAD_MISMATCH" && error.code !== "CHAIN_HEAD_RACE") throw error;
      const latest = await api("/api/crypto/operation-chains/" + encodeURIComponent(chain.chainId), {
        deviceId: context.deviceId
      });
      if (Number(latest.headIndex) === op.index && latest.headHash === localOperationHash) {
        return localOperationHash;
      }
      // Another tab/device operation won the CAS. Re-sign this still-unclaimed
      // session against the newly observed head.
    }
  }
  throw cryptoError("CRYPTO_OPERATION_CHAIN_BUSY", "同時送信が続いています。少し待ってから再送信してください。");
}

function deviceAuthorizationMessage(userId, deviceId, curve25519Key, ed25519Key) {
  return new TextEncoder().encode(
    "SecureChat device authorization:v2\n" +
    matrixUserId(userId) + "\n" + deviceId + "\n" +
    curve25519Key + "\n" + ed25519Key
  );
}

async function signDeviceAuthorization(context, deviceKeys) {
  const deviceId = deviceKeys.device_id;
  const curve25519Key = deviceKeys.keys?.["curve25519:" + deviceId];
  const ed25519Key = deviceKeys.keys?.["ed25519:" + deviceId];
  if (!curve25519Key || !ed25519Key || !context.signingPrivateKey) {
    throw cryptoError("CRYPTO_DEVICE_KEYS_INVALID", "端末公開鍵またはアカウント署名鍵がありません。");
  }
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    context.signingPrivateKey,
    deviceAuthorizationMessage(context.userId, deviceId, curve25519Key, ed25519Key)
  );
  return toBase64(new Uint8Array(signature));
}

function parseRequestBody(request) {
  try {
    return typeof request.body === "string" ? JSON.parse(request.body) : request.body;
  } catch {
    throw cryptoError("CRYPTO_SDK_REQUEST_INVALID", "暗号SDKが不正な通信要求を生成しました。");
  }
}

async function trustVerifiedDevices(context, devices) {
  for (const item of devices) {
    const userId = new UserId(item.matrixUserId);
    const deviceId = new DeviceId(item.deviceId);
    const device = await context.machine.getDevice(userId, deviceId);
    if (!device) continue;
    try {
      await device.setLocalTrust(LocalTrust.Verified);
    } finally {
      device.free();
    }
  }
}

async function processOutgoingRequest(context, request, roomSession = null, purpose = null) {
  if (!request) return;
  try {
    const body = parseRequestBody(request);

    if (request.type === RequestType.KeysUpload) {
      const authorization = body.device_keys
        ? await signDeviceAuthorization(context, body.device_keys)
        : undefined;
      const result = await api("/api/crypto/keys/upload", {
        deviceId: context.deviceId,
        method: "POST",
        body: {
          ...body,
          ...(authorization ? { account_authorization_signature: authorization } : {}),
          device_auth_signature: context.deviceAuthSignature
        }
      });
      await context.machine.markRequestAsSent(request.id, request.type, JSON.stringify(result));
      return;
    }

    if (request.type === RequestType.KeysQuery) {
      const result = await api("/api/crypto/keys/query", {
        deviceId: context.deviceId,
        method: "POST",
        body
      });
      const verifiedDevices = [];
      for (const [mxUserId, userDevices] of Object.entries(result.device_keys || {})) {
        const userId = parseMatrixUserId(mxUserId);
        for (const [deviceId, deviceKeys] of Object.entries(userDevices || {})) {
          const authorization = result.device_authorizations?.[mxUserId]?.[deviceId];
          const accepted = await context.authorizeDevice(userId, deviceId, deviceKeys, authorization);
          if (!accepted) {
            delete userDevices[deviceId];
            continue;
          }
          verifiedDevices.push({ matrixUserId: mxUserId, deviceId });
        }
      }
      const { device_authorizations: _ignored, ...matrixResponse } = result;
      await context.machine.markRequestAsSent(request.id, request.type, JSON.stringify(matrixResponse));
      await trustVerifiedDevices(context, verifiedDevices);
      return;
    }

    if (request.type === RequestType.KeysClaim) {
      const result = await api("/api/crypto/keys/claim", {
        deviceId: context.deviceId,
        method: "POST",
        body
      });
      await context.machine.markRequestAsSent(request.id, request.type, JSON.stringify(result));
      return;
    }

    if (request.type === RequestType.ToDevice) {
      let metadata = roomSession;
      if (!metadata && request.event_type === "m.room.encrypted") {
        metadata = await getVaultRecord(ROOM_SESSION_STORE, request.id);
      }
      const toDevicePurpose = metadata ? "room-key" : (request.event_type === "m.room.encrypted" ? purpose : undefined);
      if (request.event_type === "m.room.encrypted" && !metadata && toDevicePurpose !== "olm-session") {
        throw cryptoError("CRYPTO_ROOM_SESSION_METADATA_MISSING", "鍵配送要求に失効世代情報がありません。安全のため送信を停止しました。");
      }
      try {
        await api("/api/crypto/to-device", {
          deviceId: context.deviceId,
          method: "POST",
          body: {
            event_type: request.event_type,
            transaction_id: request.txn_id || request.id,
            messages: body.messages || {},
            ...(toDevicePurpose ? { to_device_purpose: toDevicePurpose } : {}),
            ...(metadata ? { room_session: { conversation_id: metadata.conversation_id, session_id: metadata.session_id } } : {})
          }
        });
      } catch (error) {
        if (metadata && error.code === "CRYPTO_MEGOLM_SESSION_STALE") {
          await context.machine.markRequestAsSent(request.id, request.type, JSON.stringify({ discarded: true, reason: "stale-revocation-epoch" }));
          await deleteVaultRecord(ROOM_SESSION_STORE, request.id);
          const staleRoom = roomId(metadata.conversation_id);
          try { await context.machine.invalidateGroupSession(staleRoom); }
          finally { staleRoom.free(); }
          await context.machine.markAllTrackedUsersAsDirty();
        }
        throw error;
      }
      await context.machine.markRequestAsSent(request.id, request.type, JSON.stringify({}));
      if (metadata) await deleteVaultRecord(ROOM_SESSION_STORE, request.id);
      return;
    }

    throw cryptoError(
      "CRYPTO_SDK_REQUEST_UNSUPPORTED",
      "まだ対応していない暗号プロトコル要求です（type " + request.type + "）。安全のため処理を中止しました。"
    );
  } finally {
    request.free?.();
  }
}
async function recoverPendingRoomKeyShares(context) {
  const pending = await getVaultRecord(PENDING_ROOM_SHARE_STORE, context.userId);
  if (!pending) return;
  const requests = await context.machine.outgoingRequests();
  const registeredSessions = new Map();
  let mustInvalidate = false;
  for (const request of requests) {
    try {
      if (request.type !== RequestType.ToDevice || request.event_type !== "m.room.encrypted") continue;
      const metadata = await getVaultRecord(ROOM_SESSION_STORE, request.id);
      if (!metadata) {
        await context.machine.markRequestAsSent(request.id, request.type, JSON.stringify({ discarded: true, reason: "missing-room-session-metadata" }));
        mustInvalidate = true;
      } else {
        registeredSessions.set(metadata.conversation_id + ":" + metadata.session_id, metadata);
      }
    } finally {
      request.free?.();
    }
  }
  for (const metadata of registeredSessions.values()) {
    try {
      await api("/api/crypto/conversations/" + encodeURIComponent(metadata.conversation_id) + "/sessions", {
        deviceId: context.deviceId,
        method: "POST",
        body: { session_id: metadata.session_id, expected_epoch: metadata.expected_epoch }
      });
    } catch (error) {
      if (error.code !== "CRYPTO_MEGOLM_SESSION_STALE") throw error;
      const retry = await context.machine.outgoingRequests();
      for (const request of retry) {
        try {
          if (request.type !== RequestType.ToDevice || request.event_type !== "m.room.encrypted") continue;
          const stored = await getVaultRecord(ROOM_SESSION_STORE, request.id);
          if (stored?.conversation_id === metadata.conversation_id && stored?.session_id === metadata.session_id) {
            await context.machine.markRequestAsSent(request.id, request.type, JSON.stringify({ discarded: true, reason: "stale-revocation-epoch" }));
            await deleteVaultRecord(ROOM_SESSION_STORE, request.id);
          }
        } finally { request.free?.(); }
      }
      mustInvalidate = true;
    }
  }
  if (mustInvalidate) {
    const room = roomId(pending.conversationId);
    try { await context.machine.invalidateGroupSession(room); }
    finally { room.free(); }
    await context.machine.markAllTrackedUsersAsDirty();
  }
  await deleteVaultRecord(PENDING_ROOM_SHARE_STORE, context.userId);
}

async function flushOutgoing(context) {
  const requests = await context.machine.outgoingRequests();
  requests.sort((left, right) =>
    (left.type === RequestType.KeysUpload ? 0 : 1) -
    (right.type === RequestType.KeysUpload ? 0 : 1)
  );
  for (const request of requests) await processOutgoingRequest(context, request);
}

async function withLock(map, key, callback) {
  const previous = map.get(key) || Promise.resolve();
  let release;
  const current = new Promise(resolve => { release = resolve; });
  const queued = previous.then(() => current);
  map.set(key, queued);
  await previous;
  try {
    return await callback();
  } finally {
    release();
    if (map.get(key) === queued) map.delete(key);
  }
}

const withRoomLock = (key, callback) => withLock(roomLocks, key, callback);
const withSyncLock = (key, callback) => withLock(syncLocks, key, callback);
const withMachineLock = (key, callback) => withLock(machineLocks, key, callback);

async function acquireDeviceOwnership(userId) {
  if (deviceOwnership.has(userId)) return;
  const lockManager = globalThis.navigator?.locks;
  if (!lockManager?.request) {
    throw cryptoError(
      "CRYPTO_CROSS_TAB_LOCK_UNAVAILABLE",
      "このブラウザーは複数タブ間の暗号鍵ロックに対応していません。安全のため前方秘匿性v2をこの環境では有効にできません。"
    );
  }
  let resolveAcquired, rejectAcquired, releaseHold;
  const acquired = new Promise((resolve, reject) => {
    resolveAcquired = resolve;
    rejectAcquired = reject;
  });
  const hold = new Promise(resolve => { releaseHold = resolve; });
  const state = { release: releaseHold, request: null };
  deviceOwnership.set(userId, state);
  state.request = lockManager.request(
    "securechat-crypto-v2-device:" + userId,
    { mode: "exclusive", ifAvailable: true },
    async lock => {
      if (!lock) {
        rejectAcquired(cryptoError(
          "CRYPTO_DEVICE_ALREADY_OPEN_IN_ANOTHER_TAB",
          "この端末の暗号化セッションは別のタブで使用中です。安全のため同じブラウザーでは1つのタブだけでv2を使用してください。"
        ));
        return;
      }
      resolveAcquired();
      await hold;
    }
  ).catch(error => rejectAcquired(error));
  try {
    await acquired;
  } catch (error) {
    deviceOwnership.delete(userId);
    state.release();
    throw error;
  }
}

function releaseDeviceOwnership(userId) {
  const state = deviceOwnership.get(userId);
  if (!state) return;
  deviceOwnership.delete(userId);
  state.release();
}

export async function initializeCryptoV2(options) {
  const userId = String(options.userId || "").toLowerCase();
  if (!/^[a-z0-9_]{3,32}$/.test(userId)) throw cryptoError("CRYPTO_USER_ID_INVALID", "ユーザーIDが不正です。");
  if (typeof options.internalUserId !== "string" ||
      typeof options.authorizeDevice !== "function" || !options.signingPrivateKey) {
    throw cryptoError("CRYPTO_IDENTITY_REQUIRED", "アカウント本人確認鍵を読み込めません。");
  }
  const authOnly = deviceAuthContexts.get(userId);
  if (authOnly) {
    deviceAuthContexts.delete(userId);
    try { authOnly.machine?.close(); } catch {}
  }
  if (machines.has(userId)) return machines.get(userId);
  if (initializers.has(userId)) return initializers.get(userId);
  const initializer = (async () => {
    await acquireDeviceOwnership(userId);
    try {
      if (machines.has(userId)) return machines.get(userId);
      // Use the deployed public asset path explicitly; bundling can change import.meta.url.
      await initAsync(new URL("/pkg/matrix_sdk_crypto_wasm_bg.wasm", window.location.origin));
      const vault = await createDeviceVault(userId);
      const machine = await OlmMachine.initialize(
        new UserId(matrixUserId(userId)),
        new DeviceId(vault.deviceId),
        vault.storeName,
        vault.storePassphrase
      );
      const authToken = await deriveDeviceAuthToken(vault.storePassphrase, userId, vault.deviceId);
      const context = {
        userId,
        internalUserId: options.internalUserId,
        matrixUserId: matrixUserId(userId),
        deviceId: vault.deviceId,
        storeName: vault.storeName,
        storePassphrase: vault.storePassphrase,
        localHistoryCryptoKeyPromise: null,
        deviceAuthToken: authToken,
        deviceAuthSignature: await signDeviceAuthToken(machine, matrixUserId(userId), userId, vault.deviceId, authToken),
        signingPrivateKey: options.signingPrivateKey,
        authorizeDevice: options.authorizeDevice,
        operationChain: options.operationChain || null,
        machine
      };
      deviceAuthTokens.set(vault.deviceId, authToken);
      machines.set(userId, context);
      try { await registerDeviceAuthToken(context); }
      catch (error) {
        if (error.code !== "CRYPTO_DEVICE_NOT_FOUND" && error.code !== "CRYPTO_DEVICE_NOT_REGISTERED") throw error;
      }
      await recoverPendingRoomKeyShares(context);
      await recoverPendingLocalHistoryPrunes(context);
      await purgeExpiredLocalHistory();
      await flushOutgoing(context);
      await registerDeviceAuthToken(context);
      await recoverDeviceApproval(context);
      return context;
    } catch (error) {
      const context = machines.get(userId);
      if (context) {
        machines.delete(userId);
        deviceAuthTokens.delete(context.deviceId);
        try { context.machine.close(); } catch {}
      }
      releaseDeviceOwnership(userId);
      throw error;
    }
  })();
  initializers.set(userId, initializer);
  try {
    return await initializer;
  } finally {
    initializers.delete(userId);
  }
}

export function cryptoDeviceId(userId) {
  return machines.get(String(userId).toLowerCase())?.deviceId || null;
}

export async function cryptoV2Status(userId) {
  const context = machines.get(String(userId).toLowerCase());
  if (!context) return { initialized: false };
  const status = await api("/api/crypto/status", { deviceId: context.deviceId });
  return { ...status, initialized: true, deviceId: context.deviceId };
}

async function applyRevocationEpochs(context, revocationEpochs) {
  if (!Array.isArray(revocationEpochs)) {
    throw cryptoError("CRYPTO_REVOCATION_EPOCH_INVALID", "失効世代情報が不正です。");
  }
  const seen = new Set();
  const pending = [];
  for (const item of revocationEpochs) {
    const rawConversationId = item?.conversation_id;
    const epoch = item?.epoch;
    if (typeof rawConversationId !== "string" ||
        !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(rawConversationId) ||
        !Number.isSafeInteger(epoch) || epoch < 1) {
      throw cryptoError("CRYPTO_REVOCATION_EPOCH_INVALID", "失効世代情報が不正です。");
    }
    const conversationId = rawConversationId.toLowerCase();
    if (seen.has(conversationId)) {
      throw cryptoError("CRYPTO_REVOCATION_EPOCH_INVALID", "失効世代情報が重複しています。");
    }
    seen.add(conversationId);
    const previous = await getVaultRecord(REVOCATION_EPOCH_STORE, conversationId);
    if (previous && (!Number.isSafeInteger(previous.epoch) || previous.epoch < 1)) {
      throw cryptoError("CRYPTO_REVOCATION_EPOCH_INVALID", "端末内の失効世代情報が不正です。");
    }
    if (previous && epoch < previous.epoch) {
      throw cryptoError("CRYPTO_REVOCATION_EPOCH_ROLLBACK", "サーバーの失効世代が巻き戻っています。安全のため送信を停止しました。");
    }
    pending.push({ conversationId, epoch, changed: !previous || epoch > previous.epoch });
  }

  const changed = pending.filter(item => item.changed);
  for (const item of changed) {
    await withRoomLock(item.conversationId, async () => {
      const room = roomId(item.conversationId);
      try { await context.machine.invalidateGroupSession(room); }
      finally { room.free(); }
    });
  }
  // Persist only after invalidation and device-list dirty marking both succeed.
  // A failed dirty update therefore retries on the next sync instead of being
  // hidden by an already-advanced local epoch.
  if (changed.length) await context.machine.markAllTrackedUsersAsDirty();
  for (const item of changed) {
    await putVaultRecord(REVOCATION_EPOCH_STORE, {
      conversationId: item.conversationId,
      epoch: item.epoch
    });
  }
  return changed.length > 0;
}

export async function syncCryptoV2(userId) {
  const key = String(userId).toLowerCase();
  return withMachineLock(key, () => withSyncLock(key, async () => {
    const context = machines.get(key);
    if (!context) throw cryptoError("CRYPTO_DEVICE_NOT_INITIALIZED", "この端末の暗号鍵が初期化されていません。");
    const data = await api("/api/crypto/sync", { deviceId: context.deviceId });
    await applyRevocationEpochs(context, data.revocation_epochs || []);
    const events = [];
    const processedEventIds = [];
    const affectedAccounts = new Set();
    for (const item of data.events || []) {
      if (!item?.event || typeof item.id !== "string") continue;
      if (item.event.type === "org.securechat.device_revoked") {
        const affectedUser = parseMatrixUserId(item.event.content?.affected_user_id);
        const eventSender = parseMatrixUserId(item.event.sender);
        if (!affectedUser || eventSender !== affectedUser) {
          throw cryptoError("CRYPTO_REVOCATION_EVENT_INVALID", "端末失効通知の送信者と対象アカウントが一致しません。");
        }
        affectedAccounts.add(affectedUser);
        processedEventIds.push(item.id);
        continue;
      }
      events.push({
        event_id: "$" + item.id.replace(/-/g, ""),
        type: item.event.type,
        sender: item.event.sender,
        origin_server_ts: Number(item.event.origin_server_ts || item.event.created_at || Date.now()),
        content: item.event.content
      });
      processedEventIds.push(item.id);
    }
    // Each surviving device receives one control event per affected account.
    // Owners invalidate every outbound session; the other participant devices
    // invalidate only the direct conversations with the affected account.
    if (affectedAccounts.size) {
      const conversations = await api("/api/conversations");
      const roomsToInvalidate = new Set();
      for (const affectedUser of affectedAccounts) {
        for (const conversation of conversations.conversations || []) {
          if (affectedUser === context.userId || conversation.peer_user_id === affectedUser) {
            roomsToInvalidate.add(conversation.id);
          }
        }
      }
      for (const conversationId of roomsToInvalidate) {
        await withRoomLock(conversationId, async () => {
          const room = roomId(conversationId);
          try {
            await context.machine.invalidateGroupSession(room);
          } finally {
            room.free();
          }
        });
      }
      await context.machine.markAllTrackedUsersAsDirty();
    }
    const counts = new Map([["signed_curve25519", Number(data.one_time_key_counts?.signed_curve25519 || 0)]]);
    const unusedFallbackKeys = new Set(data.unused_fallback_key_types || []);
    const deviceLists = new DeviceLists([], []);
    try {
      await context.machine.receiveSyncChanges(
        JSON.stringify(events),
        deviceLists,
        counts,
        unusedFallbackKeys
      );
    } finally {
      deviceLists.free();
    }
    // ACK only records that passed validation and were consumed above.
    const eventIds = processedEventIds;
    if (eventIds.length) {
      await api("/api/crypto/sync/ack", {
        deviceId: context.deviceId,
        method: "POST",
        body: { event_ids: eventIds }
      });
    }
    await flushOutgoing(context);
    // The SDK requires missing Olm sessions to be checked after sync as well as
    // before sharing a room key. Keep this operation serialized per device.
    const missing = await context.machine.getMissingSessions([]);
    if (missing) await processOutgoingRequest(context, missing, null, "olm-session");
    await flushOutgoing(context);
    return { received: events.length };
  }));
}
async function registerAndTrustParticipants(context, peerUserId) {
  const participantIds = [context.userId, peerUserId].map(matrixUserId);
  const queryUsers = participantIds.map(id => new UserId(id));
  const query = context.machine.queryKeysForUsers(queryUsers);
  await processOutgoingRequest(context, query);
  await flushOutgoing(context);
  await withSyncLock(context.userId, async () => {
    const users = participantIds.map(id => new UserId(id));
    const missing = await context.machine.getMissingSessions(users);
    if (missing) await processOutgoingRequest(context, missing, null, "olm-session");
    await flushOutgoing(context);
  });
}
function roomId(conversationId) {
  return new RoomId("!" + conversationId.replace(/-/g, "") + ":" + MATRIX_SERVER);
}

async function prepareRoom(context, conversationId, peerUserId) {
  const room = roomId(conversationId);
  const roomSettings = new RoomSettings();
  try {
    roomSettings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
    roomSettings.onlyAllowTrustedDevices = true;
    roomSettings.sessionRotationPeriodMessages = 1;
    roomSettings.sessionRotationPeriodMs = 60 * 60 * 1000;
    await context.machine.setRoomSettings(room, roomSettings);
  } finally {
    roomSettings.free();
    room.free();
  }
  // Do not distribute a room key here. The sender must first encrypt one
  // message, register its session ID/current epoch with the Worker, and only
  // then release the pending Olm-encrypted room-key requests.
  await registerAndTrustParticipants(context, peerUserId);
}

export async function getConversationCryptoMode(userId, conversationId) {
  const key = String(userId).toLowerCase();
  const context = machines.get(key) || deviceAuthContexts.get(key);
  if (!context) throw cryptoError("CRYPTO_DEVICE_NOT_INITIALIZED", "この端末の暗号鍵が初期化されていません。");
  return api("/api/crypto/conversations/" + encodeURIComponent(conversationId) + "/mode", {
    deviceId: context.deviceId
  });
}

export async function maintainPeerSessions(userId, peerUserId) {
  const key = String(userId).toLowerCase();
  if (!/^[a-z0-9_]{3,32}$/.test(key) || !/^[a-z0-9_]{3,32}$/.test(String(peerUserId || "").toLowerCase())) {
    throw cryptoError("CRYPTO_USER_ID_INVALID", "暗号化ユーザーIDが不正です。");
  }
  const context = machines.get(key);
  if (!context) throw cryptoError("CRYPTO_DEVICE_NOT_INITIALIZED", "この端末の暗号鍵が初期化されていません。");
  return withMachineLock(key, async () => {
    const current = machines.get(key);
    if (!current) throw cryptoError("CRYPTO_DEVICE_NOT_INITIALIZED", "この端末の暗号鍵が初期化されていません。");
    await registerAndTrustParticipants(current, String(peerUserId).toLowerCase());
    return { prepared: true };
  });
}

export async function prepareEncryptedConversation(userId, conversationId, peerUserId) {
  const key = String(userId).toLowerCase();
  const context = machines.get(key);
  if (!context) throw cryptoError("CRYPTO_DEVICE_NOT_INITIALIZED", "この端末の暗号鍵が初期化されていません。");
  await syncCryptoV2(userId);
  return withMachineLock(key, () => withRoomLock(conversationId, () => prepareRoom(context, conversationId, peerUserId)));
}

export async function approveAndPrepareConversation(userId, conversationId, peerUserId) {
  const key = String(userId).toLowerCase();
  const context = machines.get(key);
  if (!context) throw cryptoError("CRYPTO_DEVICE_NOT_INITIALIZED", "この端末の暗号鍵が初期化されていません。");
  await syncCryptoV2(userId);
  return withMachineLock(key, async () => {
    const mode = await api("/api/crypto/conversations/" + encodeURIComponent(conversationId) + "/mode", {
      deviceId: context.deviceId,
      method: "POST",
      body: {}
    });
    if (mode.protocolVersion === 2) {
      await withRoomLock(conversationId, () => prepareRoom(context, conversationId, peerUserId));
    }
    return mode;
  });
}

export async function encryptConversationMessage(userId, conversationId, peerUserId, text) {
  const key = String(userId).toLowerCase();
  const context = machines.get(key);
  if (!context) throw cryptoError("CRYPTO_DEVICE_NOT_INITIALIZED", "この端末の暗号鍵が初期化されていません。");
  if (typeof text !== "string") throw cryptoError("CRYPTO_MESSAGE_FORMAT_INVALID", "送信するメッセージ本文が不正です。");
  await syncCryptoV2(userId);
  return withMachineLock(key, () => withRoomLock(conversationId, async () => {
    await recoverPendingLocalHistoryPrunes(context);
    await purgeExpiredLocalHistory();
    await prepareRoom(context, conversationId, peerUserId);
    const room = roomId(conversationId);
    const settings = new EncryptionSettings();
    const sharingStrategy = CollectStrategy.onlyTrustedDevices();
    let requests = [];
    let requestIds = [];
    let sessionIdToRetire = null;
    let historyRecord = null;
    let sessionRetired = false;
    let result = null;
    const processed = new Set();
    try {
      settings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
      settings.rotationPeriod = 60n * 60n * 1_000_000n;
      settings.rotationPeriodMessages = 1n;
      settings.sharingStrategy = sharingStrategy;
      await putVaultRecord(PENDING_ROOM_SHARE_STORE, {
        userId: context.userId,
        conversationId,
        startedAt: Date.now()
      });
      requests = await context.machine.shareRoomKey(
        room,
        [new UserId(context.matrixUserId), new UserId(matrixUserId(peerUserId))],
        settings
      );
      requestIds = requests.map(request => request.id);
      if (!requests.length) {
        throw cryptoError("CRYPTO_ROOM_KEY_SHARE_EMPTY", "新しい暗号セッションの鍵配送要求がありません。安全のため送信を停止しました。");
      }
      const encryptedJson = await context.machine.encryptRoomEvent(
        room,
        "m.room.message",
        JSON.stringify({ msgtype: "m.text", body: text })
      );
      let encryptedEvent;
      try { encryptedEvent = JSON.parse(encryptedJson); }
      catch { throw cryptoError("CRYPTO_ENVELOPE_INVALID", "暗号SDKのメッセージ形式を確認できません。"); }
      if (typeof encryptedEvent.session_id !== "string" || !encryptedEvent.session_id) {
        throw cryptoError("CRYPTO_MEGOLM_SESSION_INVALID", "暗号SDKからセッションIDを取得できません。");
      }
      sessionIdToRetire = encryptedEvent.session_id;
      if (readMegolmMessageIndex(encryptedEvent.ciphertext) !== 0) {
        throw cryptoError("CRYPTO_MEGOLM_SESSION_REUSED", "新しい暗号セッションのメッセージ番号が0ではありません。送信を停止しました。");
      }
      historyRecord = await saveLocalHistoryMessage(
        context, conversationId, context.matrixUserId, context.deviceId,
        encryptedEvent, text, "outbound", Date.now() + LOCAL_HISTORY_RETENTION_MS
      );
      const epochRecord = await getVaultRecord(REVOCATION_EPOCH_STORE, conversationId);
      const expectedEpoch = Number(epochRecord?.epoch);
      if (!Number.isSafeInteger(expectedEpoch) || expectedEpoch < 1) {
        throw cryptoError("CRYPTO_REVOCATION_EPOCH_REQUIRED", "失効世代を確認できません。同期してから再送信してください。");
      }
      const roomSession = {
        conversation_id: conversationId,
        session_id: encryptedEvent.session_id,
        expected_epoch: expectedEpoch
      };
      for (const request of requests) {
        await putVaultRecord(ROOM_SESSION_STORE, {
          requestId: request.id,
          conversation_id: conversationId,
          session_id: encryptedEvent.session_id,
          expected_epoch: expectedEpoch
        });
      }
      let operationHash = null;
      try {
        if (context.operationChain?.required === true) {
          operationHash = await registerOperationChainSession(
            context, conversationId, expectedEpoch, encryptedEvent
          );
        } else {
          await api(
            "/api/crypto/conversations/" + encodeURIComponent(conversationId) + "/sessions",
            { deviceId: context.deviceId, method: "POST", body: { session_id: encryptedEvent.session_id, expected_epoch: expectedEpoch } }
          );
        }
      } catch (error) {
        if (error.code === "CRYPTO_MEGOLM_SESSION_STALE") {
          for (let index = 0; index < requests.length; index++) {
            const request = requests[index];
            const requestId = requestIds[index];
            if (processed.has(requestId)) continue;
            await context.machine.markRequestAsSent(
              requestId, request.type, JSON.stringify({ discarded: true, reason: "stale-revocation-epoch" })
            );
            await deleteVaultRecord(ROOM_SESSION_STORE, requestId);
          }
          await context.machine.markAllTrackedUsersAsDirty();
          await deleteVaultRecord(PENDING_ROOM_SHARE_STORE, context.userId);
        }
        throw error;
      }
      try {
        for (const request of requests) {
          processed.add(request.id);
          await processOutgoingRequest(context, request, roomSession);
        }
        await flushOutgoing(context);
      } catch (error) {
        if (error.code === "CRYPTO_MEGOLM_SESSION_STALE") {
          for (const request of requests) {
            await context.machine.markRequestAsSent(
              request.id, request.type, JSON.stringify({ discarded: true, reason: "stale-revocation-epoch" })
            );
            await deleteVaultRecord(ROOM_SESSION_STORE, request.id);
          }
          await context.machine.markAllTrackedUsersAsDirty();
          await deleteVaultRecord(PENDING_ROOM_SHARE_STORE, context.userId);
        }
        throw error;
      }
      result = await api(
        "/api/crypto/conversations/" + encodeURIComponent(conversationId) + "/messages",
        { deviceId: context.deviceId, method: "POST", body: { encrypted_event: encryptedEvent, ...(operationHash ? { operation_hash: operationHash } : {}) } }
      );
      await deleteVaultRecord(PENDING_ROOM_SHARE_STORE, context.userId);
      try {
        await retireMegolmSession(context, conversationId, sessionIdToRetire, "outbound");
        sessionRetired = true;
        await markLocalHistoryPruneComplete(historyRecord);
      } catch {
        result.fsPrunePending = true;
      }
      return result;
    } finally {
      if (sessionIdToRetire && !sessionRetired) {
        try {
          await retireMegolmSession(context, conversationId, sessionIdToRetire, "outbound");
          sessionRetired = true;
          if (historyRecord) await markLocalHistoryPruneComplete(historyRecord);
          if (result) result.fsPrunePending = false;
        } catch {
          if (result) result.fsPrunePending = true;
        }
      } else if (!sessionIdToRetire && requests.length && context.machine) {
        try { await context.machine.invalidateGroupSession(room); } catch {}
      }
      for (const request of requests) if (!processed.has(request.id)) request.free?.();
      settings.free();
      room.free();
    }
  }));
}

// Persist a digest of each successfully decrypted Megolm ciphertext. The SDK
// intentionally permits decrypting the same timeline payload more than once;
// SecureChat therefore enforces event replay idempotency at the application layer.
// This store is in the same device-scoped IndexedDB database as the encrypted Olm
// store, and the readwrite transaction makes duplicate claims atomic.
export async function claimDecryptedEvent(userId, conversationId, senderUserId, eventId, encryptedEvent) {
  if (typeof eventId !== "string" || !eventId.trim() || eventId.length > 256) {
    throw cryptoError("CRYPTO_EVENT_ID_INVALID", "暗号化メッセージのイベントIDが不正です。");
  }
  const fields = [
    encryptedEvent?.algorithm,
    encryptedEvent?.sender_key,
    encryptedEvent?.session_id,
    encryptedEvent?.ciphertext
  ];
  if (fields.some(value => typeof value !== "string" || !value)) {
    throw cryptoError("CRYPTO_ENVELOPE_INVALID", "暗号化メッセージの再生検査に必要な情報がありません。");
  }
  const material = JSON.stringify([String(userId).toLowerCase(), conversationId, senderUserId, ...fields]);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(material));
  const fingerprint = toBase64Url(new Uint8Array(digest));
  const db = await openVault();
  try {
    await new Promise((resolve, reject) => {
      const transaction = db.transaction(REPLAY_STORE, "readwrite");
      const store = transaction.objectStore(REPLAY_STORE);
      let replay = false;
      let failure = null;
      const lookup = store.get(fingerprint);
      lookup.onsuccess = () => {
        if (lookup.result) {
          // A message already stored under the same server event ID is a
          // legitimate history reload or duplicate delivery. The same
          // ciphertext attached to a different event ID is a replay.
          if (lookup.result.eventId === eventId) return;
          replay = true;
          transaction.abort();
          return;
        }
        store.add({
          fingerprint,
          userId: String(userId).toLowerCase(),
          conversationId,
          eventId,
          createdAt: Date.now()
        });
      };
      lookup.onerror = () => {
        failure = lookup.error || new Error("CRYPTO_REPLAY_LOOKUP_FAILED");
        transaction.abort();
      };
      transaction.oncomplete = resolve;
      transaction.onabort = () => reject(
        replay
          ? cryptoError("CRYPTO_MESSAGE_REPLAY", "同じ暗号化メッセージの再生を検出しました。")
          : failure || transaction.error || new Error("CRYPTO_REPLAY_STORE_FAILED")
      );
      transaction.onerror = () => {
        failure ||= transaction.error || new Error("CRYPTO_REPLAY_STORE_FAILED");
      };
    });
  } finally {
    db.close();
  }
}

export async function decryptConversationMessage(userId, conversationId, expectedPeerUserId, message) {
  const key = String(userId).toLowerCase();
  const context = machines.get(key);
  if (!context) throw cryptoError("CRYPTO_DEVICE_NOT_INITIALIZED", "この端末の暗号鍵が初期化されていません。");
  return withMachineLock(key, async () => {
    await recoverPendingLocalHistoryPrunes(context);
    await purgeExpiredLocalHistory();

    let encryptedEvent;
    try { encryptedEvent = JSON.parse(message.ciphertext); }
    catch { throw cryptoError("CRYPTO_ENVELOPE_INVALID", "保存された暗号化メッセージの形式が不正です。"); }

    const senderUserId = message.sender_user_id === context.internalUserId
      ? context.matrixUserId
      : matrixUserId(expectedPeerUserId);
    const senderDeviceId = message.sender_device_id;
    if (typeof senderDeviceId !== "string" || !senderDeviceId ||
        encryptedEvent.device_id !== senderDeviceId ||
        typeof encryptedEvent.sender_key !== "string") {
      throw cryptoError("CRYPTO_SENDER_DEVICE_MISMATCH", "暗号化メッセージの送信端末IDまたは公開鍵が一致しません。");
    }

    const senderDevice = await context.machine.getDevice(
      new UserId(senderUserId),
      new DeviceId(senderDeviceId)
    );
    if (!senderDevice) throw cryptoError("CRYPTO_SENDER_DEVICE_UNKNOWN", "送信端末が登録されていません。");
    let senderCurveKey = null;
    let trusted = false;
    try {
      senderCurveKey = senderDevice.curve25519Key;
      if (!senderCurveKey || senderCurveKey.toBase64() !== encryptedEvent.sender_key) {
        throw cryptoError("CRYPTO_SENDER_KEY_MISMATCH", "暗号化メッセージの送信公開鍵が一致しません。");
      }
      trusted = senderDevice.isLocallyTrusted() || senderDevice.isCrossSigningTrusted();
    } finally {
      senderCurveKey?.free?.();
      senderDevice.free();
    }
    if (!trusted) {
      throw cryptoError("CRYPTO_SENDER_DEVICE_UNVERIFIED", "送信端末の本人確認ができていません。端末指紋を確認するまで本文を表示しません。");
    }

    const cached = await loadLocalHistoryMessage(
      context, conversationId, senderUserId, senderDeviceId, encryptedEvent
    );
    if (cached) {
      await claimDecryptedEvent(context.userId, conversationId, senderUserId, message.id, encryptedEvent);
      if (cached.record.pruningPending) {
        await retireMegolmSession(
          context, conversationId, cached.record.sessionId, cached.record.pruneDirection
        );
        await markLocalHistoryPruneComplete(cached.record);
      }
      return cached.body;
    }

    let body;
    const room = roomId(conversationId);
    const event = {
      type: "m.room.encrypted",
      event_id: "$" + message.id.replace(/-/g, ""),
      sender: senderUserId,
      origin_server_ts: Number(message.created_at),
      room_id: room.toString(),
      content: encryptedEvent
    };
    const settings = new DecryptionSettings(TrustRequirement.Untrusted);
    try {
      const decrypted = await context.machine.decryptRoomEvent(JSON.stringify(event), room, settings);
      try {
        if (decrypted.sender.toString() !== senderUserId) {
          throw cryptoError("CRYPTO_SENDER_MISMATCH", "暗号化イベントの送信者が会話参加者と一致しません。");
        }
        if (decrypted.senderDevice?.toString() !== senderDeviceId ||
            decrypted.senderCurve25519Key !== encryptedEvent.sender_key) {
          throw cryptoError("CRYPTO_SENDER_DEVICE_MISMATCH", "復号結果の送信端末情報が一致しません。");
        }
        const payload = JSON.parse(decrypted.event);
        if (payload.type !== "m.room.message" || typeof payload.content?.body !== "string") {
          throw cryptoError("CRYPTO_MESSAGE_FORMAT_INVALID", "復号したメッセージ形式が不正です。");
        }
        body = payload.content.body;
      } finally {
        // Never close OlmMachine while a WASM DecryptedRoomEvent is alive.
        decrypted.free();
      }
    } finally {
      settings.free();
      room.free();
    }

    await claimDecryptedEvent(context.userId, conversationId, senderUserId, message.id, encryptedEvent);
    const historyRecord = await saveLocalHistoryMessage(
      context, conversationId, senderUserId, senderDeviceId,
      encryptedEvent, body,
      expectedHistoryPruneDirection(context, senderUserId, senderDeviceId, encryptedEvent),
      message.expires_at || message.expiresAt
    );
    if (historyRecord.pruningPending) {
      await retireMegolmSession(context, conversationId, encryptedEvent.session_id, historyRecord.pruneDirection);
      await markLocalHistoryPruneComplete(historyRecord);
    }
    return body;
  });
}

export const __cryptoV2TestHooks = Object.freeze({
  saveLocalHistoryMessage,
  loadLocalHistoryMessage,
  retireMegolmSession,
  recoverPendingLocalHistoryPrunes,
  applyRevocationEpochs
});

export async function initializeDeviceAuthContext(userId) {
  const normalizedUserId = String(userId).toLowerCase();
  const existing = machines.get(normalizedUserId) || deviceAuthContexts.get(normalizedUserId);
  if (existing) return existing;
  const vault = await createDeviceVault(normalizedUserId);
  const authToken = await deriveDeviceAuthToken(vault.storePassphrase, normalizedUserId, vault.deviceId);
  const context = {
    userId: normalizedUserId,
    internalUserId: null,
    matrixUserId: matrixUserId(normalizedUserId),
    deviceId: vault.deviceId,
    deviceAuthToken: authToken,
    deviceAuthSignature: null,
    machine: null,
    authOnly: true
  };
  deviceAuthTokens.set(vault.deviceId, authToken);
  try {
    try {
      await registerDeviceAuthToken(context);
    } catch (error) {
      if (error.code === "CRYPTO_DEVICE_AUTH_TOKEN_SIGNATURE_REQUIRED") {
        throw cryptoError(
          "CRYPTO_DEVICE_AUTH_SETUP_REQUIRED",
          "この端末の認証更新が必要です。チャット画面を開いて再読み込みし、端末認証を完了してください。"
        );
      }
      throw error;
    }
    deviceAuthContexts.set(normalizedUserId, context);
    return context;
  } catch (error) {
    deviceAuthTokens.delete(vault.deviceId);
    throw error;
  }
}

export async function listCryptoDevices(userId) {
  const key = String(userId).toLowerCase();
  const context = machines.get(key) || deviceAuthContexts.get(key);
  if (!context) throw cryptoError("CRYPTO_DEVICE_NOT_INITIALIZED", "この端末の暗号鍵が初期化されていません。");
  return api("/api/crypto/devices", { deviceId: context.deviceId });
}

export async function approveCryptoDevice(userId, targetDeviceId) {
  const key = String(userId).toLowerCase();
  const context = machines.get(key) || deviceAuthContexts.get(key);
  if (!context) throw cryptoError("CRYPTO_DEVICE_NOT_INITIALIZED", "この端末の暗号鍵が初期化されていません。");
  if (targetDeviceId === context.deviceId) {
    throw cryptoError("CRYPTO_CANNOT_APPROVE_CURRENT_DEVICE", "現在使用中の端末は自分自身を承認できません。");
  }
  const result = await api("/api/crypto/devices/" + encodeURIComponent(targetDeviceId) + "/approve", {
    deviceId: context.deviceId,
    method: "POST",
    body: {}
  });
  if (!context.authOnly) await syncCryptoV2(userId);
  return result;
}

export async function revokeCryptoDevice(userId, targetDeviceId) {
  const key = String(userId).toLowerCase();
  const context = machines.get(key) || deviceAuthContexts.get(key);
  if (!context) throw cryptoError("CRYPTO_DEVICE_NOT_INITIALIZED", "この端末の暗号鍵が初期化されていません。");
  if (targetDeviceId === context.deviceId) {
    throw cryptoError("CRYPTO_CANNOT_REVOKE_CURRENT_DEVICE", "現在使用中の端末はここから失効できません。");
  }
  const result = await api("/api/crypto/devices/" + encodeURIComponent(targetDeviceId) + "/revoke", {
    deviceId: context.deviceId,
    method: "POST",
    body: {}
  });
  // The Worker advances conversation epochs atomically with revocation. Read
  // them immediately so this initiating device invalidates its own sessions.
  if (!context.authOnly) await syncCryptoV2(userId);
  return result;
}

export async function getCryptoDeviceState(userId) {
  const key = String(userId).toLowerCase();
  const context = machines.get(key) || deviceAuthContexts.get(key);
  if (!context) return { initialized: false, deviceId: null };
  const status = await api("/api/crypto/status", { deviceId: context.deviceId });
  return { initialized: true, deviceId: context.deviceId, ...status };
}

export async function closeCryptoV2(userId) {
  const key = String(userId).toLowerCase();
  const hadFullContext = machines.has(key);
  try {
    await withMachineLock(key, async () => {
      const context = machines.get(key) || deviceAuthContexts.get(key);
      if (context) {
        machines.delete(key);
        deviceAuthContexts.delete(key);
        deviceAuthTokens.delete(context.deviceId);
        try { context.machine?.close(); } catch {}
      }
    });
  } finally {
    if (hadFullContext) releaseDeviceOwnership(key);
  }
}
