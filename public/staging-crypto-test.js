const $ = (id) => document.getElementById(id);
const encoder = new TextEncoder();
const STORE_PREFIX = "securechat-staging-test-v1:";
let state = null;
let lastOperation = null;

function log(value) {
  const stamp = new Date().toLocaleTimeString();
  $("log").textContent = stamp + " " + (typeof value === "string" ? value : JSON.stringify(value, null, 2)) + "\n\n" + $("log").textContent;
}
function toBase64(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function toBase64Url(bytes) {
  return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function randomBytes(length = 32) {
  return crypto.getRandomValues(new Uint8Array(length));
}
function loadState() {
  const userId = $("userId").value.trim().toLowerCase();
  try { state = JSON.parse(localStorage.getItem(STORE_PREFIX + userId) || "null"); }
  catch { state = null; }
  return state;
}
function saveState() {
  localStorage.setItem(STORE_PREFIX + state.userId, JSON.stringify(state));
}
async function api(path, { method = "GET", body, withDevice = true } = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (withDevice && state?.device) {
    headers["X-SecureChat-Device"] = state.device.deviceId;
    headers["X-SecureChat-Device-Token"] = state.device.token;
  }
  const response = await fetch(path, {
    method, credentials: "same-origin", cache: "no-store", headers,
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const data = response.status === 204 ? {} : await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.message || data.error || "HTTP " + response.status);
    error.code = data.error || "HTTP_" + response.status;
    error.status = response.status;
    throw error;
  }
  return data;
}
async function auth(path) {
  const userId = $("userId").value.trim().toLowerCase();
  const password = $("password").value;
  const data = await api(path, { method: "POST", body: { userId, password }, withDevice: false });
  state = loadState() || { userId };
  state.userId = userId;
  saveState();
  $("authState").textContent = "ログイン中: " + userId;
  log(data);
}
$("register").addEventListener("click", async () => {
  try { await auth("/api/auth/register"); }
  catch (error) { log({ step: "register", error: error.code }); }
});
$("login").addEventListener("click", async () => {
  try { await auth("/api/auth/login"); }
  catch (error) { log({ step: "login", error: error.code }); }
});

async function ensureIdentity() {
  if (!state) throw new Error("先にログインしてください。");
  if (!state.identityPrivateJwk) {
    const pair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]
    );
    state.identityPrivateJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
    state.identityPublicKey = toBase64(await crypto.subtle.exportKey("raw", pair.publicKey));
    saveState();
  }
  const privateKey = await crypto.subtle.importKey(
    "jwk", state.identityPrivateJwk, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]
  );
  await api("/api/crypto/test/identity", {
    method: "POST",
    body: { identity_signing_public_key: state.identityPublicKey },
    withDevice: false
  });
  return privateKey;
}

async function setupDevice() {
  if (!state) throw new Error("先にログインしてください。");
  const identityPrivateKey = await ensureIdentity();
  if (!state.device) {
    const ed = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const curve = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    const deviceId = "SC_" + Array.from(randomBytes(16), byte => byte.toString(16).padStart(2, "0")).join("");
    const token = toBase64Url(randomBytes(32));
    const edPublicKey = toBase64(await crypto.subtle.exportKey("raw", ed.publicKey));
    const curvePublicKey = toBase64(await crypto.subtle.exportKey("raw", curve.publicKey));
    const deviceKeys = {
      user_id: "@" + state.userId + ":securechat.invalid",
      device_id: deviceId,
      algorithms: ["m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"],
      keys: {
        ["curve25519:" + deviceId]: curvePublicKey,
        ["ed25519:" + deviceId]: edPublicKey
      },
      display_name: "SecureChat staging browser test",
      signatures: {}
    };
    const accountMessage = "SecureChat device authorization:v2\n" +
      deviceKeys.user_id + "\n" + deviceId + "\n" + curvePublicKey + "\n" + edPublicKey;
    const accountSignature = toBase64(await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" }, identityPrivateKey, encoder.encode(accountMessage)
    ));
    const deviceAuthMessage = "SecureChat device-auth v1\\n" + state.userId +
      "\\n" + deviceId + "\\n" + token;
    const deviceAuthSignature = toBase64(await crypto.subtle.sign(
      { name: "Ed25519" }, ed.privateKey, encoder.encode(deviceAuthMessage)
    ));
    state.device = {
      deviceId, token, edPrivateJwk: await crypto.subtle.exportKey("jwk", ed.privateKey),
      curvePublicKey, edPublicKey, deviceKeys, accountSignature, deviceAuthSignature
    };
    saveState();
  }
  const data = await api("/api/crypto/keys/upload", {
    method: "POST",
    body: {
      device_keys: state.device.deviceKeys,
      account_authorization_signature: state.device.accountSignature,
      device_auth_signature: state.device.deviceAuthSignature,
      one_time_keys: {},
      fallback_keys: {}
    }
  });
  $("deviceState").textContent = "端末登録済み: " + state.device.deviceId +
    " / 承認: " + (data.approvedAt || "サーバー応答を確認");
  log({ step: "device-upload", data });
}
$("setupDevice").addEventListener("click", async () => {
  try { await setupDevice(); }
  catch (error) { log({ step: "device-setup", error: error.code || error.message }); }
});

$("createConversation").addEventListener("click", async () => {
  try {
    if (!state?.device) throw new Error("先に端末鍵を登録してください。");
    const peerUserId = $("peerUserId").value.trim().toLowerCase();
    const data = await api("/api/crypto/test/conversations", {
      method: "POST", body: { peer_user_id: peerUserId }, withDevice: false
    });
    state.conversationId = data.conversationId;
    saveState();
    $("conversationState").textContent = "会話ID: " + state.conversationId;
    log({ step: "conversation-created", data });
  } catch (error) { log({ step: "conversation", error: error.code || error.message }); }
});

async function ensureChain() {
  if (!state?.device) throw new Error("端末鍵がありません。");
  if (!state.chain) {
    state.chain = {
      chainId: Array.from(randomBytes(16), byte => byte.toString(16).padStart(2, "0")).join(""),
      initialHeadHash: toBase64Url(randomBytes(32))
    };
    saveState();
  }
  await api("/api/crypto/operation-chains", {
    method: "POST",
    body: { chain_id: state.chain.chainId, initial_head_hash: state.chain.initialHeadHash }
  });
  return api("/api/crypto/operation-chains/" + encodeURIComponent(state.chain.chainId));
}
function canonicalOperation(op) {
  return JSON.stringify([
    "SecureChat crypto operation chain:v1",
    op.server_id, op.chain_id, op.generation, op.index, op.prev_hash,
    op.nonce, op.operation_type, op.conversation_id, op.conversation_epoch,
    op.session_id, op.session_key_commitment
  ]);
}
async function operationHash(op) {
  const bytes = encoder.encode("SecureChat crypto operation hash:v1\0" + canonicalOperation(op));
  return toBase64Url(await crypto.subtle.digest("SHA-256", bytes));
}
async function makeOperation(envelope, chainState, sessionId = envelope.session_id) {
  const edPrivateKey = await crypto.subtle.importKey(
    "jwk", state.device.edPrivateJwk, { name: "Ed25519" }, true, ["sign"]
  );
  const commitment = toBase64Url(await crypto.subtle.digest(
    "SHA-256", encoder.encode(JSON.stringify(envelope))
  ));
  const op = {
    server_id: "securechat-staging",
    chain_id: state.chain.chainId,
    generation: Number(chainState.generation),
    index: Number(chainState.headIndex) + 1,
    prev_hash: chainState.headHash,
    nonce: toBase64Url(randomBytes(32)),
    operation_type: "megolm-session-register",
    conversation_id: state.conversationId,
    conversation_epoch: 1,
    session_id: sessionId,
    session_key_commitment: commitment
  };
  const signature = toBase64Url(await crypto.subtle.sign(
    { name: "Ed25519" }, edPrivateKey, encoder.encode(canonicalOperation(op))
  ));
  return { operation: op, signature, operationHash: await operationHash(op), envelope };
}
function makeEnvelope(sessionId = toBase64Url(randomBytes(32))) {
  return {
    algorithm: "m.megolm.v1.aes-sha2",
    ciphertext: toBase64Url(randomBytes(128)),
    session_id: sessionId,
    sender_key: state.device.curvePublicKey,
    device_id: state.device.deviceId
  };
}
async function submitOperation(prepared) {
  return api("/api/crypto/operation-chains/" + encodeURIComponent(state.chain.chainId) + "/operations", {
    method: "POST",
    body: { operation: prepared.operation, signature: prepared.signature }
  });
}
async function sendPrepared(prepared, sendMessage = true) {
  const accepted = await submitOperation(prepared);
  if (sendMessage) {
    const message = await api(
      "/api/crypto/conversations/" + encodeURIComponent(state.conversationId) + "/messages",
      { method: "POST", body: { encrypted_event: prepared.envelope, operation_hash: accepted.headHash } }
    );
    return { accepted, message };
  }
  return { accepted };
}
$("sendOne").addEventListener("click", async () => {
  try {
    if (!state?.conversationId) throw new Error("先にテスト会話を作成してください。");
    await ensureChain();
    const chainState = await api("/api/crypto/operation-chains/" + encodeURIComponent(state.chain.chainId));
    const prepared = await makeOperation(makeEnvelope(), chainState);
    const result = await sendPrepared(prepared, true);
    lastOperation = prepared;
    log({ step: "single-send", result });
  } catch (error) { log({ step: "single-send", error: error.code || error.message }); }
});
$("replay").addEventListener("click", async () => {
  try {
    if (!lastOperation) throw new Error("先に通常送信を実行してください。");
    const result = await submitOperation(lastOperation);
    log({ step: "replay-unexpectedly-accepted", result });
  } catch (error) { log({ step: "replay-result", expectedRejection: error.code || error.message }); }
});
$("reuse").addEventListener("click", async () => {
  try {
    if (!lastOperation) throw new Error("先に通常送信を実行してください。");
    const chainState = await api("/api/crypto/operation-chains/" + encodeURIComponent(state.chain.chainId));
    const reusedEnvelope = makeEnvelope(lastOperation.operation.session_id);
    const prepared = await makeOperation(reusedEnvelope, chainState);
    const result = await submitOperation(prepared);
    log({ step: "session-id-reuse-unexpectedly-accepted", result });
  } catch (error) { log({ step: "session-id-reuse-result", expectedRejection: error.code || error.message }); }
});
$("concurrent").addEventListener("click", async () => {
  try {
    if (!state?.conversationId) throw new Error("先にテスト会話を作成してください。");
    await ensureChain();
    const chainState = await api("/api/crypto/operation-chains/" + encodeURIComponent(state.chain.chainId));
    const first = await makeOperation(makeEnvelope(), chainState);
    const second = await makeOperation(makeEnvelope(), chainState);
    const outcomes = await Promise.allSettled([submitOperation(first), submitOperation(second)]);
    const acceptedIndex = outcomes.findIndex(item => item.status === "fulfilled");
    if (acceptedIndex >= 0) {
      const winner = acceptedIndex === 0 ? first : second;
      const accepted = outcomes[acceptedIndex].value;
      const message = await api(
        "/api/crypto/conversations/" + encodeURIComponent(state.conversationId) + "/messages",
        { method: "POST", body: { encrypted_event: winner.envelope, operation_hash: accepted.headHash } }
      );
      log({ step: "concurrent-send", outcomes: outcomes.map(item => item.status === "fulfilled" ? "accepted" : item.reason.code || "rejected"), message });
    } else {
      log({ step: "concurrent-send", outcomes: outcomes.map(item => item.reason.code || "rejected") });
    }
  } catch (error) { log({ step: "concurrent-send", error: error.code || error.message }); }
});
$("restore").addEventListener("click", async () => {
  try {
    if (!state?.chain) throw new Error("このブラウザーにチェーン情報がありません。");
    const chainState = await api("/api/crypto/operation-chains/" + encodeURIComponent(state.chain.chainId));
    log({ step: "restored-chain-state", chainState });
  } catch (error) { log({ step: "restore", error: error.code || error.message }); }
});

window.addEventListener("DOMContentLoaded", () => {
  loadState();
  if (state) {
    $("userId").value = state.userId;
    $("authState").textContent = "保存済みテスト設定あり。ログインしてください。";
    if (state.device) $("deviceState").textContent = "保存済み端末: " + state.device.deviceId;
    if (state.conversationId) $("conversationState").textContent = "保存済み会話: " + state.conversationId;
  }
});
