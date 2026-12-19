// SAS (Short Authentication String) + QR verification helpers.
//
// Pure functions only; no storage, no network. Key normalization matches the
// existing fingerprint calculation: the identitySigningPublicKey string as
// registered on the server (base64, P-256 raw point) is used verbatim.
//
// The static SAS is 10 emoji from a 64-symbol table = 60 bits. The 8 digits
// are derived from the same 64-bit value and carry only ~27 bits on their
// own, so they are an auxiliary check only: verification must require all
// 10 emoji to match (the UI enforces an explicit all-emoji confirmation
// before the trust button can be pressed). A malicious
// server would need ~2^60 offline trials to find a substitute key pair with
// a matching SAS, which is out of practical reach; QR (full fingerprint)
// remains the first choice in person. A commitment+nonce SAS can replace
// this later without changing the trust model (verifiedPeerPins).

export const SAS_EMOJI = [
  "🐶", "🐱", "🐭", "🐹", "🐰", "🦊", "🐻", "🐼",
  "🐨", "🐯", "🦁", "🐮", "🐷", "🐸", "🐵", "🐔",
  "🐧", "🐦", "🦉", "🦄", "🐝", "🦋", "🐢", "🐙",
  "🦀", "🐠", "🐳", "🌸", "🌻", "🌲", "🍎", "🍐",
  "🍊", "🍋", "🍇", "🍓", "🍒", "🍑", "🥝", "🍍",
  "🥕", "🌽", "🍞", "🧀", "🍰", "🍩", "☕", "🍵",
  "⚽", "🏀", "🎾", "🎲", "🎸", "🎺", "🚗", "🚲",
  "✈️", "🚀", "⛵", "🏠", "🔑", "💡", "📚", "🎁"
];

function sasInput(userIdA, signingKeyA, userIdB, signingKeyB) {
  const pair = (userId, key) => userId + ":" + key;
  const pairs = [pair(userIdA, signingKeyA), pair(userIdB, signingKeyB)].sort();
  return "SecureChat SAS:v1\n" + pairs[0] + "\n" + pairs[1];
}

export async function deriveSas(userIdA, signingKeyA, userIdB, signingKeyB) {
  const digest = new Uint8Array(await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(sasInput(userIdA, signingKeyA, userIdB, signingKeyB))
  ));
  // First 60 bits -> ten 6-bit indices.
  let bits = 0n;
  for (let i = 0; i < 8; i++) bits = (bits << 8n) | BigInt(digest[i]);
  const emoji = [];
  for (let i = 0; i < 10; i++) {
    emoji.push(SAS_EMOJI[Number((bits >> BigInt(58 - i * 6)) & 63n)]);
  }
  const digits = String(Number(bits % 100000000n)).padStart(8, "0");
  return { emoji, digits: digits.slice(0, 4) + " " + digits.slice(4) };
}

export async function signingKeyFingerprint(signingPublicKey) {
  // Same normalization as publicKeyFingerprint in app.js: SHA-256 over the
  // raw key bytes decoded from the registered base64 string.
  const raw = Uint8Array.from(atob(signingPublicKey), (char) => char.charCodeAt(0));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", raw));
  return [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

// QR payload carries public data only (userId + full fingerprint), no expiry:
// rotating the account key changes the fingerprint, which automatically
// invalidates old QR codes at scan time.
export function buildVerifyQrPayload(userId, fingerprint) {
  return "securechat://verify?v=1&u=" + encodeURIComponent(userId) + "&k=" + fingerprint;
}

export function parseVerifyQrPayload(text) {
  if (typeof text !== "string" || text.length > 256) return null;
  const match = text.match(/^securechat:\/\/verify\?v=1&u=([a-z0-9_]{3,32})&k=([a-f0-9]{64})$/);
  return match ? { userId: match[1], fingerprint: match[2] } : null;
}
