const textEncoder = new TextEncoder();

function encodeBase64(bytes) {
  let raw = "";
  for (const byte of bytes) raw += String.fromCharCode(byte);
  return btoa(raw);
}

function decodeBase64(value) {
  if (typeof value !== "string" || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new Error("IDENTITY_BACKUP_ENCODING_INVALID");
  }
  return Uint8Array.from(atob(value), char => char.charCodeAt(0));
}

export const IDENTITY_BACKUP_ITERATIONS = 250000;


const MAX_BACKUP_TRUSTED_PEERS = 64;
const USER_ID_PATTERN = /^[a-z0-9_]{3,32}$/;

function validFingerprintKey(value) {
  try {
    const bytes = decodeBase64(value);
    return bytes.length === 65 && bytes[0] === 4;
  } catch {
    return false;
  }
}

function readPinMap(value, label) {
  if (value === undefined || value === null) return {};
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("IDENTITY_BACKUP_TRUST_INVALID");
  }
  const entries = Object.entries(value);
  if (entries.length > MAX_BACKUP_TRUSTED_PEERS) {
    throw new Error("IDENTITY_BACKUP_TRUST_LIMIT");
  }
  const result = {};
  for (const [userId, key] of entries) {
    if (!USER_ID_PATTERN.test(userId) || !validFingerprintKey(key)) {
      throw new Error("IDENTITY_BACKUP_TRUST_INVALID");
    }
    result[userId] = key;
  }
  return result;
}

// Local pins take precedence over an older portable backup. A verified pin is
// retained only when it still matches the effective pin; a mismatch therefore
// fails closed and requires a fresh out-of-band fingerprint check.
export function mergeIdentityTrustPins(backupPayload = {}, localRecord = {}) {
  const backupPins = readPinMap(backupPayload.peerPins, "backup");
  const localPins = readPinMap(localRecord?.peerPins, "local");
  const backupVerified = backupPayload.verifiedPeerIds === undefined
    ? readPinMap(backupPayload.verifiedPeerPins, "backup-verified")
    : (() => {
        if (!Array.isArray(backupPayload.verifiedPeerIds) ||
            backupPayload.verifiedPeerIds.length > MAX_BACKUP_TRUSTED_PEERS ||
            new Set(backupPayload.verifiedPeerIds).size !== backupPayload.verifiedPeerIds.length ||
            backupPayload.verifiedPeerIds.some(id => typeof id !== "string" || !USER_ID_PATTERN.test(id))) {
          throw new Error("IDENTITY_BACKUP_TRUST_INVALID");
        }
        return Object.fromEntries(backupPayload.verifiedPeerIds
          .filter(userId => backupPins[userId])
          .map(userId => [userId, backupPins[userId]]));
      })();
  const localVerified = readPinMap(localRecord?.verifiedPeerPins, "local-verified");
  const peerPins = { ...backupPins, ...localPins };
  if (Object.keys(peerPins).length > MAX_BACKUP_TRUSTED_PEERS) {
    throw new Error("IDENTITY_BACKUP_TRUST_LIMIT");
  }
  const verifiedPeerPins = {};
  for (const [userId, key] of Object.entries({ ...backupVerified, ...localVerified })) {
    if (peerPins[userId] === key) verifiedPeerPins[userId] = key;
  }
  return { peerPins, verifiedPeerPins };
}

export async function deriveIdentityBackupKey(password, salt, cryptoApi = globalThis.crypto) {
  if (typeof password !== "string" || !password || !(salt instanceof Uint8Array) || salt.length !== 16) {
    throw new Error("IDENTITY_BACKUP_INPUT_INVALID");
  }
  const material = await cryptoApi.subtle.importKey(
    "raw", textEncoder.encode(password), "PBKDF2", false, ["deriveKey"]
  );
  return cryptoApi.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: IDENTITY_BACKUP_ITERATIONS },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encryptIdentityBackup(payload, password, cryptoApi = globalThis.crypto) {
  const salt = cryptoApi.getRandomValues(new Uint8Array(16));
  const iv = cryptoApi.getRandomValues(new Uint8Array(12));
  const key = await deriveIdentityBackupKey(password, salt, cryptoApi);
  const plaintext = textEncoder.encode(JSON.stringify(payload));
  const ciphertext = await cryptoApi.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    plaintext
  );
  if (ciphertext.byteLength > 12000) {
    throw new Error("IDENTITY_BACKUP_TRUST_LIMIT");
  }
  return {
    version: 1,
    salt: encodeBase64(salt),
    iv: encodeBase64(iv),
    ciphertext: encodeBase64(new Uint8Array(ciphertext))
  };
}

export async function decryptIdentityBackup(backup, password, cryptoApi = globalThis.crypto) {
  try {
    if (!backup || backup.version !== 1) throw new Error("IDENTITY_BACKUP_VERSION_INVALID");
    const salt = decodeBase64(backup.salt);
    const iv = decodeBase64(backup.iv);
    const ciphertext = decodeBase64(backup.ciphertext);
    if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 64 || ciphertext.length > 12000) {
      throw new Error("IDENTITY_BACKUP_SIZE_INVALID");
    }
    const key = await deriveIdentityBackupKey(password, salt, cryptoApi);
    const plaintext = await cryptoApi.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
    const payload = JSON.parse(new TextDecoder().decode(plaintext));
    if (payload?.version !== 1 ||
        typeof payload.identityPublicKey !== "string" ||
        typeof payload.identitySigningPublicKey !== "string" ||
        !payload.ecdhPrivateJwk ||
        !payload.signingPrivateJwk) {
      throw new Error("IDENTITY_BACKUP_PAYLOAD_INVALID");
    }
    const privateKey = await cryptoApi.subtle.importKey(
      "jwk", payload.ecdhPrivateJwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]
    );
    const signingPrivateKey = await cryptoApi.subtle.importKey(
      "jwk", payload.signingPrivateJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]
    );
    const ecdhPublicKey = await cryptoApi.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: payload.ecdhPrivateJwk.x, y: payload.ecdhPrivateJwk.y, ext: true, key_ops: [] },
      { name: "ECDH", namedCurve: "P-256" }, true, []
    );
    const signingPublicKey = await cryptoApi.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: payload.signingPrivateJwk.x, y: payload.signingPrivateJwk.y, ext: true, key_ops: [] },
      { name: "ECDSA", namedCurve: "P-256" }, true, []
    );
    const [actualIdentityPublic, actualSigningPublic] = await Promise.all([
      cryptoApi.subtle.exportKey("raw", ecdhPublicKey),
      cryptoApi.subtle.exportKey("raw", signingPublicKey)
    ]);
    if (encodeBase64(new Uint8Array(actualIdentityPublic)) !== payload.identityPublicKey ||
        encodeBase64(new Uint8Array(actualSigningPublic)) !== payload.identitySigningPublicKey) {
      throw new Error("IDENTITY_BACKUP_KEY_PAIR_MISMATCH");
    }
    return {
      privateKey,
      publicKey: payload.identityPublicKey,
      signingPrivateKey,
      signingPublicKey: payload.identitySigningPublicKey,
      backupPayload: payload
    };
  } catch {
    const error = new Error("暗号鍵バックアップを復号できません。パスワードを確認してください。");
    error.code = "IDENTITY_BACKUP_PASSWORD_MISMATCH";
    throw error;
  }
}
