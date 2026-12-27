import { decryptIdentityBackup, encryptIdentityBackup } from "./identity-backup.js?v=20261223-cache1";
import { fingerprintsMatch } from "./identity-fingerprint.js?v=20261223-cache1";
import { initI18n, t, getLocale, getBrowserLocale, translateText } from "./i18n.js?v=20261225-verify2";
import { runAutomaticCryptoKeyExchange } from "./crypto-automation.js?v=20261223-cache1";
import { renderAvatar } from "./avatar.js?v=20261223-cache1";
import { deriveSas, buildVerifyQrPayload, parseVerifyQrPayload, signingKeyFingerprint } from "./sas.js?v=20261223-cache1";
import { drawQrToCanvas as drawVerifyQr } from "./qr.js?v=20261223-cache1";
import { initVoiceCall } from "./voice-call.js?v=20261225-voice1";

initI18n();
const $ = (s) => document.querySelector(s);
const el = {
  connection: $("#connection-pill"), connectionLabel: $("#connection-label"),
  list: $("#message-list"), input: $("#message-input"), send: $("#send-button"),
  count: $("#character-count"), profile: $("#profile-name"), avatar: $("#profile-avatar"),
  logout: $("#logout-button"), authLoading: $("#auth-loading"), deleteAccount: $("#delete-account-button"), toast: $("#toast"), gate: $("#auth-gate"),
  form: $("#auth-form"), title: $("#auth-title"), description: $("#auth-description"),
  error: $("#auth-error"), submit: $("#auth-submit"), user: $("#auth-user-id"),
  password: $("#auth-password"), passwordHint: $("#password-hint"),
  inviteCode: $("#auth-invite-code"), inviteCodeField: $("#invite-code-field"),
  registrationInvite: $("#registration-invite-result"), registrationInviteButton: $("#registration-invite-button"),
  loginTab: $("#login-tab"), registerTab: $("#register-tab"),
  search: $("#user-search-input"), searchButton: $("#user-search-button"),
  results: $("#user-search-results"), contacts: $("#contact-list"), invitations: $("#invitation-list"),
  conversations: $("#conversation-list"), adminLink: $("#admin-link"),
  messagesTab: $("#messages-tab"), contactsTab: $("#contacts-tab"),
  messagesScreen: $("#messages-screen"), contactsScreen: $("#contacts-screen"),
  contactProfileView: $("#contact-profile-view"), contactProfileTitle: $("#contact-profile-title"),
  contactProfileId: $("#contact-profile-id"), contactProfileAvatar: $("#contact-profile-avatar"), contactProfileLocale: $("#contact-profile-locale"),
  contactProfileMessage: $("#contact-profile-message-button"), profileBack: $("#profile-back-button"), announcements: $("#public-announcements"), announcementsList: $("#public-announcements-list"), contactCount: $("#contact-count"),
  conversationCount: $("#conversation-count"), passwordChangeGate: $("#password-change-gate"), passwordChangeForm: $("#password-change-form"), currentAdminPassword: $("#current-admin-password"), newAdminPassword: $("#new-admin-password"), confirmAdminPassword: $("#confirm-admin-password"), passwordChangeError: $("#password-change-error"), passwordChangeSubmit: $("#password-change-submit"), chatTitle: $("#chat-title"),
  chatSubtitle: $("#chat-subtitle"), securityTitle: $("#security-title"),
  securityDescription: $("#security-description"), securityTag: $("#security-tag"),
  composerHint: $("#composer-hint"), fingerprint: $("#key-fingerprint"),
  mobileBack: $("#mobile-back-button"),
  unreadTotal: $("#unread-total"), notificationButton: $("#notification-enable-button"),
  cryptoV2Status: $("#crypto-v2-status"),
  groupCreateButton: $("#group-create-button"), groupCreatePanel: $("#group-create-panel"),
  groupTitleInput: $("#group-title-input"), groupMemberChoices: $("#group-member-choices"),
  groupCreateSubmit: $("#group-create-submit"), groupPanel: $("#group-panel"),
  identitySetupPanel: $("#identity-setup-panel"), identitySetupMessage: $("#identity-setup-message"),
  identityRetryPassword: $("#identity-retry-password"), identityRetryButton: $("#identity-retry-button"),
};
const MAX_MESSAGE_LENGTH = 2000;
const DB_NAME = "securechat-local-keys";
const STORE = "identity";
let currentUser = null, authMode = "login", toastTimer = null, authTimer = null, cryptoV2Required = false, cryptoV2Mode = "off";
let identityPrivateKey = null, identityPublicKey = null, identitySigningPublicKey = null;
let activeConversation = null, activeKey = null, activeProfileUserId = null, activeSidebarScreen = "messages", activeProtocolVersion = 1, cryptoV2Module = null, cryptoV2Ready = false, cryptoV2StatusMessage = "", busy = false, refreshTimer = null, mobileView = "list";
const openingConversationPeers = new Set();
let messageLoadBusy = false, lastMessageCreatedAt = 0, lastMessageId = "", connectionCheckTick = 0;
let cryptoMessagesNeedRetry = false;
let messagePollTick = 0, lastCryptoInboxSyncAt = 0;
let lastCryptoV2ReadinessErrorAt = 0;
const CRYPTO_INBOX_SYNC_INTERVAL_MS = 15000;
const previousUnreadCounts = new Map();
let originalDocumentTitle = document.title;
let unreadCountsInitialized = false;
let unreadRefreshTick = 0, unreadRefreshBusy = false, unreadRefreshRequestId = 0;
let notificationConversationHandled = false;
let cryptoModeRefreshTick = 0;
let activeCryptoMode = { protocolVersion: 1, approvedByMe: false, approvedByPeer: false };
const autoV2ApprovalInFlight = new Set();
let cryptoMaintenanceInFlight = false, cryptoMaintenanceTick = 0;
let cryptoV2InitializationError = null;
let activePeerSigningKey = null, activePeerIdentityTrusted = false;
let knownContacts = [], activeGroupMembers = [], activeGroupUnverified = [];
let knownOutgoingInvitees = null, invitationPollTick = 0;
const verifyPromptShownFor = new Set();

function toast(message, duration = 3200) {
  el.toast.textContent = translateText(message);
  el.toast.classList.add("visible");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.toast.classList.remove("visible"), duration);
}
function appError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}
function formatError(error, prefix = "") {
  const code = typeof error?.code === "string" && /^[A-Z][A-Z0-9_]{1,63}$/.test(error.code)
    ? error.code : "CLIENT_ERROR";
  const message = typeof error?.message === "string" && error.message
    ? translateText(error.message) : (getLocale()==="ja"?"予期しないエラーが発生しました。":"An unexpected error occurred.");
  return translateText(prefix) + message + "\n" + (getLocale()==="ja"?"エラーコード: ":"Error code: ") + code;
}
function showError(error, prefix = "") {
  toast(formatError(error, prefix), 8000);
}
function setError(target, error, prefix = "") {
  target.textContent = formatError(error, prefix);
}
function state(value, label) {
  el.connection.dataset.state = value;
  el.connectionLabel.textContent = translateText(label);
  updateSend();
}
async function refreshConnectionStatus() {
  if (!navigator.onLine) {
    state("offline", "オフライン・ローカル表示");
    return false;
  }
  try {
    const health = await api("/api/health");
    if (health.status !== "ok" || health.database !== "connected") {
      throw appError("SERVER_NOT_READY", "サーバーの準備状態を確認できません。");
    }
    state("connected", "オンライン");
    return true;
  } catch {
    state("offline", "サーバー未接続・ローカル表示");
    return false;
  }
}
async function closeCryptoV2Session() {
  try {
    if(cryptoV2Module?.closeCryptoV2 && currentUser) {
      await cryptoV2Module.closeCryptoV2(currentUser.userId);
    }
  } catch(error) {
    console.error("SecureChat crypto v2 close failed:",error?.code||"CRYPTO_CLOSE_ERROR");
  } finally {
    cryptoV2Module=null;
    cryptoV2Ready=false;
    activeProtocolVersion=1;
    activeCryptoMode={protocolVersion:1,approvedByMe:false,approvedByPeer:false};
    activePeerSigningKey=null;
    activePeerIdentityTrusted=false;
  }
}
function updateNotificationButton() {
  if(!el.notificationButton)return;
  if(!("Notification" in window)) {
    el.notificationButton.hidden=true;
    return;
  }
  el.notificationButton.hidden=false;
  if(Notification.permission==="granted") {
    el.notificationButton.textContent=t("notification.enabled");
    el.notificationButton.disabled=false;
  } else if(Notification.permission==="denied") {
    el.notificationButton.textContent=t("notification.denied");
    el.notificationButton.disabled=true;
  } else {
    el.notificationButton.textContent=t("notification.enable");
    el.notificationButton.disabled=false;
  }
}
function decodeVapidPublicKey(value) {
  const normalized=value.replace(/-/g,"+").replace(/_/g,"/");
  const padded=normalized+"=".repeat((4-normalized.length%4)%4);
  return Uint8Array.from(atob(padded),char=>char.charCodeAt(0));
}
async function enableBrowserNotifications() {
  if(!("Notification" in window) || !("serviceWorker" in navigator) || !("PushManager" in window)) {
    toast("このブラウザーはWeb Push通知に対応していません。",5000);
    return;
  }
  if(!currentUser) {
    toast("通知を設定するにはログインしてください。");
    return;
  }
  try {
    let permission=Notification.permission;
    if(permission!=="granted")permission=await Notification.requestPermission();
    updateNotificationButton();
    if(permission!=="granted") {
      toast(t("notifications.denied"),5000);
      return;
    }
    const registration=await navigator.serviceWorker.register("/sw.js",{scope:"/"});
    await navigator.serviceWorker.ready;
    const config=await api("/api/push/public-key");
    const existing=await registration.pushManager.getSubscription();
    const subscription=existing || await registration.pushManager.subscribe({
      userVisibleOnly:true,
      applicationServerKey:decodeVapidPublicKey(config.publicKey)
    });
    await api("/api/push/subscriptions",{method:"POST",body:subscription.toJSON()});
    updateNotificationButton();
    toast("ブラウザーを閉じていても、新着メッセージを通知できるようになりました。",5000);
  } catch(error) {
    toast(error?.message || "プッシュ通知を設定できませんでした。",5000);
  }
}
async function notifyUnreadConversation(conversation) {
  const peer=conversation.peer_user_id;
  const body="@"+peer+" から新着メッセージがあります。";
  toast(body,4500);
  if(!("Notification" in window) || Notification.permission!=="granted")return;
  try {
    const registration=await navigator.serviceWorker?.getRegistration("/");
    if(registration) {
      await registration.showNotification(translateText("SecureChat — 新着メッセージ"),{
        body:translateText(body),
        tag:"securechat-conversation-"+conversation.id,
        data:{url:"/#conversation="+encodeURIComponent(conversation.id)}
      });
    } else {
      new Notification(translateText("SecureChat — 新着メッセージ"),{body:translateText(body),tag:"securechat-conversation-"+conversation.id});
    }
  } catch { /* Browser notification display can be blocked by platform settings. */ }
}
function applyUnreadCounts(conversations) {
  const unreadTotal=conversations.reduce((sum,c)=>sum+Number(c.unread_count||0),0);
  el.unreadTotal.textContent="未読 "+unreadTotal;
  el.unreadTotal.hidden=unreadTotal===0;
  document.title=unreadTotal ? "("+unreadTotal+") "+originalDocumentTitle : originalDocumentTitle;

  const nextUnreadCounts=new Map();
  for(const conversation of conversations) {
    const count=Number(conversation.unread_count||0);
    nextUnreadCounts.set(conversation.id,count);
    const previous=previousUnreadCounts.get(conversation.id)||0;
    if(unreadCountsInitialized && count>previous) {
      // Share the last notified unread count across tabs so two open tabs do
      // not raise duplicate notifications for the same conversation update.
      const notificationKey="securechat-notified:"+currentUser.id+":"+conversation.id;
      try {
        const lastNotified=Number(localStorage.getItem(notificationKey)||"0");
        if(count>lastNotified) {
          localStorage.setItem(notificationKey,String(count));
          notifyUnreadConversation(conversation);
        }
      } catch {
        // Storage may be unavailable in private browsing; Notification tags
        // still coalesce notifications from tabs where supported.
        notifyUnreadConversation(conversation);
      }
    } else if(unreadCountsInitialized && count<previous) {
      try {
        localStorage.setItem("securechat-notified:"+currentUser.id+":"+conversation.id,String(count));
      } catch { /* Cross-tab deduplication is best-effort only. */ }
    }

    const button=[...el.conversations.querySelectorAll("[data-conversation-id]")]
      .find(item=>item.dataset.conversationId===String(conversation.id));
    const badge=button?.querySelector(".unread-badge");
    if(badge) {
      badge.textContent=count>99?"99+":String(count);
      badge.hidden=count===0;
    }
  }
  previousUnreadCounts.clear();
  for(const [id,count] of nextUnreadCounts)previousUnreadCounts.set(id,count);
  unreadCountsInitialized=true;
}

async function refreshUnreadCounts() {
  if(!currentUser || !navigator.onLine || unreadRefreshBusy)return;
  unreadRefreshBusy=true;
  const requestId=++unreadRefreshRequestId;
  try {
    const data=await api("/api/conversations");
    if(!currentUser || requestId!==unreadRefreshRequestId)return;
    const conversations=data.conversations||[];
    applyUnreadCounts(data.conversations||[]);
    if(!notificationConversationHandled) {
      const targetId=location.hash.match(/^#conversation=([a-f0-9-]{36})$/i)?.[1] || null;
      const target=targetId && conversations.find(item=>item.id===targetId);
      if(target) {
        notificationConversationHandled=true;
        history.replaceState(null,"",location.pathname);
        void selectConversation({id:target.id,peer_user_id:target.peer_user_id});
      }
    }
  } finally {
    unreadRefreshBusy=false;
  }
}

function setMobileView(view) {
  mobileView = view;
  const isMobile = window.matchMedia("(max-width: 680px)").matches;
  document.body.classList.toggle("mobile-chat", isMobile && view === "chat");
  document.body.classList.toggle("mobile-list", isMobile && view !== "chat");
}
function updateSend() {
  el.count.textContent = Array.from(el.input.value).length + " / " + MAX_MESSAGE_LENGTH;
  el.input.disabled = !currentUser || !identityPrivateKey || !activeConversation || busy || (activeProtocolVersion===2 && !cryptoV2Ready) || (activeConversation?.kind==="group" && (!cryptoV2Ready || activeGroupUnverified.length>0));
  el.send.disabled = !navigator.onLine || el.connection.dataset.state !== "connected" || !currentUser || !activeConversation || busy ||
    !identityPrivateKey || (activeProtocolVersion===2 && !cryptoV2Ready) ||
    (activeConversation?.kind==="group" && (!cryptoV2Ready || activeGroupUnverified.length>0)) ||
    (cryptoV2Required && activeProtocolVersion!==2) || !el.input.value.trim();
}
function time(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : new Intl.DateTimeFormat(getLocale()==="ja"?"ja-JP":"en-US", {hour:"2-digit",minute:"2-digit"}).format(date);
}
function openKeyDb() {
  return new Promise((resolve,reject) => {
    const req = indexedDB.open(DB_NAME,1);
    req.onupgradeneeded = () => { if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE,{keyPath:"userId"}); };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function storedIdentity(userId) {
  const db=await openKeyDb();
  return new Promise((resolve,reject)=>{
    const req=db.transaction(STORE,"readonly").objectStore(STORE).get(userId);
    req.onsuccess=()=>{db.close();resolve(req.result||null);};
    req.onerror=()=>{db.close();reject(req.error);};
  });
}
async function saveIdentity(userId,record) {
  const db=await openKeyDb();
  return new Promise((resolve,reject)=>{
    const tx=db.transaction(STORE,"readwrite");
    tx.objectStore(STORE).put(Object.assign({userId},record));
    tx.oncomplete=()=>{db.close();resolve();};
    tx.onerror=()=>{db.close();reject(tx.error);};
  });
}
async function removeIdentity(userId) {
  const db=await openKeyDb();
  return new Promise((resolve,reject)=>{
    const tx=db.transaction(STORE,"readwrite");
    tx.objectStore(STORE).delete(userId);
    tx.oncomplete=()=>{db.close();resolve();};
    tx.onerror=()=>{db.close();reject(tx.error);};
  });
}
function toB64(bytes) {
  let s=""; for(const b of bytes)s+=String.fromCharCode(b); return btoa(s);
}
function fromB64(s) { return Uint8Array.from(atob(s),c=>c.charCodeAt(0)); }
function fromB64Url(s) {
  const normalized=s.replace(/-/g,"+").replace(/_/g,"/");
  const padded=normalized+"=".repeat((4-normalized.length%4)%4);
  return Uint8Array.from(atob(padded),c=>c.charCodeAt(0));
}
async function publicKeyFingerprint(base64Key) {
  const digest=await crypto.subtle.digest("SHA-256",fromB64(base64Key));
  const hex=Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,"0")).join("").toUpperCase();
  return hex.match(/.{1,4}/g).join(" ");
}

async function api(path, options={}) {
  let response;
  try {
    response=await fetch(path,{
      method:options.method||"GET",credentials:"same-origin",cache:"no-store",
      headers:Object.assign({Accept:"application/json"},options.body?{"Content-Type":"application/json"}:{}),
      ...(options.body?{body:JSON.stringify(options.body)}:{})
    });
  } catch {
    state("offline", "サーバー未接続・ローカル表示");
    throw appError("NETWORK_ERROR","サーバーに接続できません。通信状態を確認してください。");
  }
  const data=response.status===204?{}:await response.json().catch(()=>({}));
  if(!response.ok) {
    const known={
      USER_NOT_FOUND:"そのユーザーIDは見つかりません。",
      RECIPIENT_KEY_MISSING:"相手がまだ公開鍵を登録していません。相手に一度ログインしてもらってください。",
      CONTACT_APPROVAL_REQUIRED:"相手の連絡先招待を承認してください。",
      CONTACT_PERMISSION_REQUIRED:"連絡先確認が解除されたため、このチャットは利用できません。",
      CONTACT_NOT_FOUND:"このユーザーは連絡先にありません。",
      OTP_INVALID:"コードが正しくありません。",
      OTP_NOT_CONFIGURED:"サーバー側のOTP秘密鍵が未設定です。Cloudflare WorkerのSecretにCONTACT_OTP_PEPPERを登録してください。",
      INVITATION_ALREADY_ACCEPTED:"相手は既に最初のコードを確認しています。",
      OTP_EXPIRED:"コードの有効期限が切れました。相手に新しいコードを発行してもらってください。",
      OTP_ATTEMPTS_EXCEEDED:"入力回数の上限に達しました。新しい招待からやり直してください。",
      INVALID_OTP_FORMAT:"8桁の数字を入力してください。",
      INVITATION_EXISTS:"この相手との招待は既に進行中です。下の招待欄を確認してください。",
      ALREADY_CONTACT:"このユーザーは既に確認済みの連絡先です。",
      INVITATION_NOT_ACCEPTED:"先に相手からの招待コードを確認してください。",
      INVITATION_ALREADY_ACCEPTED:"相手は既に最初のコードを確認しています。",
      INVITATION_NOT_FOUND:"招待が見つからないか、有効期限が切れています。",
      OTP_NOT_CONFIGURED:"サーバー側のOTP秘密鍵が未設定です。管理者の設定が必要です。",
      INVITE_CODE_REQUIRED:"新規登録には招待コードが必要です。",
      INVITE_CODE_INVALID:"招待コードが無効・使用済み・期限切れです。",
      INVITE_LIMIT_REACHED:"有効な招待コードは最大5件までです。",
      CONVERSATION_NOT_FOUND:"チャットが見つかりません。",
      IDENTITY_KEY_CONFLICT:"このアカウントの暗号鍵が別端末で変更されています。元の端末で同期の初期設定を完了してください。",
      IDENTITY_BACKUP_REQUIRED:"このブラウザーのアプリが古い可能性があります。Ctrl+Shift+R（MacはCommand+Shift+R）でページを強制再読み込みしてください。サイトデータや保存済み暗号鍵は削除しないでください。",
      IDENTITY_BACKUP_INVALID:"暗号化バックアップの形式を確認できません。ページを強制再読み込みして再度ログインしてください。サイトデータは削除しないでください。",
      IDENTITY_BACKUP_PASSWORD_REQUIRED:"暗号鍵を同期するため、パスワードを入力して再ログインしてください。",
      IDENTITY_BACKUP_PASSWORD_MISMATCH:"暗号鍵バックアップを復号できません。パスワードを確認してください。",
      IDENTITY_BACKUP_SETUP_REQUIRED:"このアカウントの秘密鍵は元の端末内にだけ保存され、同期バックアップがありません。元の端末とブラウザーのサイトデータを保持してください。現在の旧形式鍵は安全にエクスポートできないため、再ログインだけではバックアップを作成できません。元の端末を使えない場合、この端末だけで秘密鍵を復元することはできません。"
    };
    const code=typeof data.error==="string"&&/^[A-Z][A-Z0-9_]{1,63}$/.test(data.error)
      ? data.error : "HTTP_"+response.status;
    throw appError(code,known[data.error]||data.message||("通信エラー ("+response.status+")"));
  }
  return data;
}
function identityProofMessage(userId,identityPublicKey) {
  return new TextEncoder().encode("SecureChat identity-key-proof:v1\n"+userId+"\n"+identityPublicKey);
}
async function createPortableIdentity(password,peerPins={}) {
  const ecdh=await crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveBits"]);
  const signing=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
  const ecdhPrivateJwk=await crypto.subtle.exportKey("jwk",ecdh.privateKey);
  const signingPrivateJwk=await crypto.subtle.exportKey("jwk",signing.privateKey);
  const publicKey=toB64(new Uint8Array(await crypto.subtle.exportKey("raw",ecdh.publicKey)));
  const signingPublicKey=toB64(new Uint8Array(await crypto.subtle.exportKey("raw",signing.publicKey)));
  const privateKey=await crypto.subtle.importKey("jwk",ecdhPrivateJwk,{name:"ECDH",namedCurve:"P-256"},false,["deriveBits"]);
  const signingPrivateKey=await crypto.subtle.importKey("jwk",signingPrivateJwk,{name:"ECDSA",namedCurve:"P-256"},false,["sign"]);
  const signature=await crypto.subtle.sign(
    {name:"ECDSA",hash:"SHA-256"},signingPrivateKey,
    identityProofMessage(currentUser.userId,publicKey)
  );
  const identityBackup=await encryptIdentityBackup({
    version:1,identityPublicKey:publicKey,identitySigningPublicKey:signingPublicKey,
    ecdhPrivateJwk,signingPrivateJwk
  },password);
  return {
    record:{privateKey,publicKey,signingPrivateKey,signingPublicKey,peerPins},
    identityPublicKey:publicKey,identitySigningPublicKey:signingPublicKey,
    identityKeySignature:toB64(new Uint8Array(signature)),identityBackup
  };
}
function setIdentityRecord(record) {
  identityPrivateKey=record.privateKey;
  identityPublicKey=record.publicKey;
  identitySigningPublicKey=record.signingPublicKey;
}
function deviceAuthorizationMessage(userId,deviceId,curve25519Key,ed25519Key) {
  return new TextEncoder().encode(
    "SecureChat device authorization:v2\n"+
    "@"+userId+":securechat.invalid\n"+deviceId+"\n"+
    curve25519Key+"\n"+ed25519Key
  );
}
async function verifiedAccountRoot(userId) {
  if(userId===currentUser.userId)return {identitySigningPublicKey};
  const peer=await api("/api/keys/"+encodeURIComponent(userId));
  if(!peer.identitySigningPublicKey || !peer.identityKeySignature) {
    throw appError("IDENTITY_KEY_LEGACY_FORMAT","相手の署名付きアカウント鍵がありません。");
  }
  const verifyKey=await crypto.subtle.importKey("raw",fromB64(peer.identitySigningPublicKey),{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
  const proof=await crypto.subtle.verify(
    {name:"ECDSA",hash:"SHA-256"},verifyKey,fromB64(peer.identityKeySignature),
    identityProofMessage(userId,peer.identityPublicKey)
  );
  if(!proof)throw appError("IDENTITY_KEY_SIGNATURE_INVALID","相手のアカウント鍵署名が正しくありません。");
  const ownRecord=await storedIdentity(currentUser.userId);
  if(ownRecord?.verifiedPeerPins?.[userId]!==peer.identitySigningPublicKey) {
    throw appError("IDENTITY_FINGERPRINT_NOT_VERIFIED","相手のアカウント鍵をこの端末で信頼していません。");
  }
  return peer;
}
async function isVerifiedContact(peerUserId) {
  const result=await api("/api/contacts");
  return Array.isArray(result.contacts) &&
    result.contacts.some(contact=>contact?.userId===peerUserId);
}
async function authorizeCryptoDevice(matrixId,deviceId,deviceKeys,accountSignature) {
  const match=typeof matrixId==="string" && matrixId.match(/^@([a-z0-9_]{3,32}):securechat\.invalid$/);
  if(!match || typeof deviceId!=="string" || !deviceKeys ||
     deviceKeys.user_id!==matrixId || deviceKeys.device_id!==deviceId) return false;
  const userId=match[1];
  let root;
  try { root=await verifiedAccountRoot(userId); }
  catch(error) {
    if(error.code==="IDENTITY_FINGERPRINT_NOT_VERIFIED")return false;
    throw error;
  }
  const curve=deviceKeys.keys?.["curve25519:"+deviceId];
  const ed=deviceKeys.keys?.["ed25519:"+deviceId];
  if(typeof curve!=="string" || typeof ed!=="string" ||
     !/^[A-Za-z0-9+/_-]{43}=?$/.test(curve) || !/^[A-Za-z0-9+/_-]{43}=?$/.test(ed) ||
     typeof accountSignature!=="string")return false;
  const key=await crypto.subtle.importKey("raw",fromB64(root.identitySigningPublicKey),{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
  return crypto.subtle.verify(
    {name:"ECDSA",hash:"SHA-256"},key,fromB64(accountSignature),
    deviceAuthorizationMessage(userId,deviceId,curve,ed)
  );
}
async function confirmPeerFingerprint(peerUserId,peer) {
  const fingerprint=await publicKeyFingerprint(peer.identitySigningPublicKey);
  const supplied=window.prompt(translateText(
    "@"+peerUserId+" の指紋を電話・対面など別の安全な経路で照合してください。\n\n"+
    "表示された64桁のSHA-256指紋と完全一致した場合だけ入力してください。\n\n"+fingerprint
  ));
  if(supplied===null)return false;
  if(!fingerprintsMatch(supplied,fingerprint)) {
    showError(appError("IDENTITY_FINGERPRINT_MISMATCH","指紋が一致しません。端末を信頼済みにしていません。"));
    return false;
  }
  const latest=await api("/api/keys/"+encodeURIComponent(peerUserId));
  if(latest.identitySigningPublicKey!==peer.identitySigningPublicKey ||
     latest.identityPublicKey!==peer.identityPublicKey) {
    throw appError("IDENTITY_KEY_CHANGED_AGAIN","照合中に相手の鍵が変更されました。再読み込みして確認してください。");
  }
  const rootKey=await crypto.subtle.importKey("raw",fromB64(latest.identitySigningPublicKey),{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
  const valid=await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},rootKey,
    fromB64(latest.identityKeySignature),identityProofMessage(peerUserId,latest.identityPublicKey));
  if(!valid)throw appError("IDENTITY_KEY_SIGNATURE_INVALID","相手の公開鍵署名を検証できません。");
  const ownRecord=await storedIdentity(currentUser.userId);
  const verifiedPeerPins={...(ownRecord?.verifiedPeerPins||{})};
  verifiedPeerPins[peerUserId]=latest.identitySigningPublicKey;
  await saveIdentity(currentUser.userId,{...ownRecord,verifiedPeerPins});
  return true;
}
// --- SAS / QR verification -------------------------------------------------
// Trust is established once, out of band: compare the SAS emoji/digits with
// the peer over another channel (or scan their QR in person), then the
// verified pin makes every later device key exchange automatic. A key
// change always requires re-verification; nothing here auto-trusts.
async function pinVerifiedPeer(peerUserId, peer) {
  const latest = await api("/api/keys/" + encodeURIComponent(peerUserId));
  if (latest.identitySigningPublicKey !== peer.identitySigningPublicKey ||
      latest.identityPublicKey !== peer.identityPublicKey) {
    throw appError("IDENTITY_KEY_CHANGED_AGAIN", "照合中に相手の鍵が変更されました。再読み込みして確認してください。");
  }
  const rootKey = await crypto.subtle.importKey("raw", fromB64(latest.identitySigningPublicKey),
    { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const valid = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, rootKey,
    fromB64(latest.identityKeySignature), identityProofMessage(peerUserId, latest.identityPublicKey));
  if (!valid) throw appError("IDENTITY_KEY_SIGNATURE_INVALID", "相手の公開鍵署名を検証できません。");
  const ownRecord = await storedIdentity(currentUser.userId);
  const peerPins = { ...(ownRecord?.peerPins || {}), [peerUserId]: latest.identitySigningPublicKey };
  const verifiedPeerPins = { ...(ownRecord?.verifiedPeerPins || {}), [peerUserId]: latest.identitySigningPublicKey };
  await saveIdentity(currentUser.userId, { ...ownRecord, peerPins, verifiedPeerPins });
  if (activeConversation?.peerUserId === peerUserId) activePeerIdentityTrusted = true;
  activeGroupUnverified = activeGroupUnverified.filter(userId => userId !== peerUserId);
  return true;
}

let verifySocket = null, verifySocketRetryTimer = null;
const verifyPromptInFlight = new Set();
function sendVerifyNotice(type, peerUserId) {
  try {
    if (verifySocket?.readyState === WebSocket.OPEN) {
      verifySocket.send(JSON.stringify({ type, to: peerUserId }));
    }
  } catch { /* prompt is best-effort; manual path remains */ }
}
function startVerifySocket() {
  if (!currentUser || verifySocket) return;
  const protocol = location.protocol === "https:" ? "wss:" : "ws:";
  const socket = new WebSocket(protocol + "//" + location.host + "/api/verify/ws");
  verifySocket = socket;
  socket.addEventListener("message", async (event) => {
    let payload;
    try { payload = JSON.parse(event.data); } catch { return; }
    if (payload?.type !== "verify:request" && payload?.type !== "verify:done") return;
    const from = payload.from;
    if (typeof from !== "string" || from === currentUser?.userId) return;
    await refreshSidebar().catch(() => {});
    if (!knownContacts.some(c => c.userId === from)) return;
    // A notice only opens the dialog. Trust still requires the manual
    // all-emoji SAS match or QR fingerprint match on this device.
    const noticeText = "@" + from + " " + t(payload.type === "verify:done"
      ? "verify.doneReceived" : "verify.requestReceived");
    toast(noticeText, 8000);
    // A request and its completion can arrive close together (or both peers
    // can complete at once). Never replace an already-open verification panel
    // or start overlapping dialogs for the same peer.
    if (verifyPromptInFlight.has(from) || !el.fingerprint.hidden) return;
    verifyPromptInFlight.add(from);
    showSasVerification(from, null, { fromRemote: true })
      .catch(error => showError(error))
      .finally(() => verifyPromptInFlight.delete(from));
  });
  socket.addEventListener("close", () => {
    if (verifySocket === socket) verifySocket = null;
    if (currentUser) {
      clearTimeout(verifySocketRetryTimer);
      verifySocketRetryTimer = setTimeout(startVerifySocket, 10000);
    }
  });
  socket.addEventListener("error", () => { try { socket.close(); } catch {} });
}
function stopVerifySocket() {
  clearTimeout(verifySocketRetryTimer);
  const socket = verifySocket;
  verifySocket = null;
  try { socket?.close(); } catch {}
}

async function showSasVerification(peerUserId, onDone = null, options = {}) {
  const peer = await api("/api/keys/" + encodeURIComponent(peerUserId));
  if (!peer.identitySigningPublicKey || !peer.identityKeySignature) {
    throw appError("IDENTITY_KEY_LEGACY_FORMAT", "相手の署名付きアカウント鍵がありません。");
  }
  if (!options.fromRemote) sendVerifyNotice("verify:request", peerUserId);
  const sas = await deriveSas(currentUser.userId, identitySigningPublicKey,
    peerUserId, peer.identitySigningPublicKey);
  const ownFingerprint = await signingKeyFingerprint(identitySigningPublicKey);
  el.fingerprint.replaceChildren();
  const heading = document.createElement("strong");
  heading.textContent = "@" + peerUserId + " との本人確認（SAS照合）";
  const explanation = document.createElement("p");
  explanation.textContent = "電話・対面・別の安全なアプリで、相手の画面の絵文字10個すべてが同じ順番で表示されているか読み合わせてください。数字は補助であり、数字だけの一致では不十分です。絵文字10個すべての一致を確認した場合だけ「一致した」を押してください。一度照合すれば、以後の端末鍵交換は自動です。";
  const emoji = document.createElement("p");
  emoji.className = "sas-emoji";
  emoji.textContent = sas.emoji.join(" ");
  const digits = document.createElement("p");
  digits.className = "sas-digits";
  digits.textContent = sas.digits;
  const status = document.createElement("p");
  status.setAttribute("role", "status");
  const emojiConfirmLabel = document.createElement("label");
  emojiConfirmLabel.className = "sas-emoji-confirm";
  const emojiConfirm = document.createElement("input");
  emojiConfirm.type = "checkbox";
  emojiConfirmLabel.append(emojiConfirm,
    document.createTextNode(" 絵文字10個すべてが一致したことを確認しました（数字だけでは不十分です）"));
  const match = document.createElement("button");
  match.type = "button"; match.className = "crypto-v2-button";
  match.textContent = "一致した（信頼する）";
  // The digits alone carry only ~27 bits (same value as the emoji), so the
  // trust button stays disabled until the user confirms all 10 emoji match.
  match.disabled = true;
  emojiConfirm.addEventListener("change", () => { match.disabled = !emojiConfirm.checked; });
  match.addEventListener("click", async () => {
    match.disabled = true;
    try {
      await pinVerifiedPeer(peerUserId, peer);
      sendVerifyNotice("verify:done", peerUserId);
      el.fingerprint.hidden = true;
      toast("@" + peerUserId + " を信頼済みにしました。鍵交換は自動で行われます。");
      await runAutomaticCryptoMaintenance({ force: true }).catch(() => {});
      if (activeConversation?.kind === "group") { renderGroupPanel(); updateSend(); }
      else await maybeAutoApproveCryptoV2ForActiveConversation();
      if (onDone) await onDone();
    } catch (error) { status.textContent = formatError(error); match.disabled = !emojiConfirm.checked; }
  });
  const mismatch = document.createElement("button");
  mismatch.type = "button"; mismatch.className = "crypto-v2-button";
  mismatch.textContent = "一致しない（信頼しない）";
  mismatch.addEventListener("click", () => {
    status.textContent = "照合を中止しました。鍵が差し替えられている可能性があるため、信頼登録は行っていません。";
  });
  // QR: show own payload for in-person scanning; scan or paste the peer's.
  const qrLabel = document.createElement("p");
  qrLabel.textContent = "対面ではQRでも照合できます。あなたの照合コード:";
  const ownPayload = document.createElement("code");
  ownPayload.className = "verify-qr-payload";
  ownPayload.textContent = buildVerifyQrPayload(currentUser.userId, ownFingerprint);
  const qrCanvas = document.createElement("canvas");
  qrCanvas.className = "verify-qr-canvas";
  qrCanvas.setAttribute("aria-label", "あなたの照合用QRコード");
  drawVerifyQr(qrCanvas, ownPayload.textContent);
  const scan = document.createElement("button");
  scan.type = "button"; scan.className = "crypto-v2-button";
  scan.textContent = "相手のQRをカメラで読み取る";
  scan.addEventListener("click", async () => {
    scan.disabled = true;
    try {
      const text = await scanVerifyQrWithCamera(status);
      if (text) await acceptVerifyQrPayload(text, peerUserId, peer, status, onDone);
    } catch (error) { status.textContent = formatError(error); }
    finally { scan.disabled = false; }
  });
  const paste = document.createElement("input");
  paste.type = "text"; paste.autocomplete = "off"; paste.spellcheck = false; paste.maxLength = 256;
  paste.placeholder = "相手の照合コードを貼り付け（カメラが使えない場合）";
  const pasteButton = document.createElement("button");
  pasteButton.type = "button"; pasteButton.className = "crypto-v2-button";
  pasteButton.textContent = "貼り付けたコードで照合";
  pasteButton.addEventListener("click", async () => {
    try { await acceptVerifyQrPayload(paste.value.trim(), peerUserId, peer, status, onDone); }
    catch (error) { status.textContent = formatError(error); }
  });
  el.fingerprint.append(heading, explanation, emoji, digits, emojiConfirmLabel, match, mismatch,
    qrLabel, qrCanvas, ownPayload, scan, paste, pasteButton, status);
  el.fingerprint.hidden = false;
  el.fingerprint.scrollIntoView({ block: "nearest" });
}

async function acceptVerifyQrPayload(text, peerUserId, peer, status, onDone) {
  const parsed = parseVerifyQrPayload(text);
  if (!parsed) throw appError("VERIFY_QR_INVALID", "照合コードの形式が正しくありません。");
  if (parsed.userId !== peerUserId) {
    throw appError("VERIFY_QR_USER_MISMATCH", "このコードは @" + parsed.userId + " のもので、照合対象と一致しません。");
  }
  const fingerprint = await signingKeyFingerprint(peer.identitySigningPublicKey);
  if (parsed.fingerprint !== fingerprint) {
    // Key rotation (or substitution) invalidates old QR codes automatically.
    throw appError("VERIFY_QR_FINGERPRINT_MISMATCH", "指紋が現在の鍵と一致しません。古いコードか、鍵が変更されています。信頼登録は行っていません。");
  }
  await pinVerifiedPeer(peerUserId, peer);
  sendVerifyNotice("verify:done", peerUserId);
  el.fingerprint.hidden = true;
  toast("@" + peerUserId + " をQRで照合し、信頼済みにしました。");
  await runAutomaticCryptoMaintenance({ force: true }).catch(() => {});
  if (activeConversation?.kind === "group") { renderGroupPanel(); updateSend(); }
  else await maybeAutoApproveCryptoV2ForActiveConversation();
  if (onDone) await onDone();
}

// Camera scanning is best-effort: BarcodeDetector where available, otherwise
// the SAS comparison / paste path above remains the fallback.
async function scanVerifyQrWithCamera(status) {
  if (!navigator.mediaDevices?.getUserMedia || typeof BarcodeDetector === "undefined") {
    status.textContent = "このブラウザーではカメラ読み取りを使えません。SAS読み合わせか、照合コードの貼り付けを使ってください。";
    return null;
  }
  const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
  const video = document.createElement("video");
  video.playsInline = true; video.muted = true; video.srcObject = stream;
  video.className = "verify-qr-video";
  el.fingerprint.append(video);
  try {
    await video.play();
    const detector = new BarcodeDetector({ formats: ["qr_code"] });
    const deadline = Date.now() + 60000;
    while (Date.now() < deadline) {
      const codes = await detector.detect(video).catch(() => []);
      const raw = codes.find(code => typeof code.rawValue === "string")?.rawValue;
      if (raw) return raw;
      await new Promise(resolve => setTimeout(resolve, 250));
    }
    status.textContent = "QRコードを読み取れませんでした。SAS読み合わせを使ってください。";
    return null;
  } finally {
    stream.getTracks().forEach(track => track.stop());
    video.remove();
  }
}

// --- Group conversations ---------------------------------------------------
function groupTitle(conversation) {
  return conversation.title || "グループ（" + Number(conversation.member_count || 0) + "人）";
}
function activeGroupParticipantIds() {
  return activeGroupMembers
    .filter(member => member.state === "active" && member.userId !== currentUser.userId)
    .map(member => member.userId);
}
async function refreshActiveGroupMembers() {
  const detail = await api("/api/conversations/" + activeConversation.id + "/members");
  activeGroupMembers = detail.members || [];
  activeConversation.title = detail.title;
  activeConversation.myRole = detail.myRole;
  activeConversation.myState = detail.myState;
  const ownRecord = await storedIdentity(currentUser.userId);
  const verified = ownRecord?.verifiedPeerPins || {};
  activeGroupUnverified = [];
  for (const member of activeGroupMembers) {
    if (member.state !== "active" || member.userId === currentUser.userId) continue;
    const peer = await api("/api/keys/" + encodeURIComponent(member.userId)).catch(() => null);
    if (!peer || verified[member.userId] !== peer.identitySigningPublicKey) {
      activeGroupUnverified.push(member.userId);
    }
  }
  return detail;
}
function renderGroupPanel() {
  if (!el.groupPanel) return;
  if (activeConversation?.kind !== "group") { el.groupPanel.hidden = true; return; }
  el.groupPanel.replaceChildren();
  const heading = document.createElement("strong");
  heading.textContent = "メンバー（サーバー報告）";
  el.groupPanel.append(heading);
  for (const member of activeGroupMembers) {
    const row = document.createElement("div");
    row.className = "group-member-row";
    const label = document.createElement("span");
    const stateLabel = member.state === "invited" ? "招待中" : member.role === "owner" ? "管理者" : "参加中";
    const unverified = activeGroupUnverified.includes(member.userId);
    label.textContent = "@" + member.userId + "（" + stateLabel + (unverified ? "・未照合" : "") + "）";
    row.append(label);
    if (unverified) {
      const verify = document.createElement("button");
      verify.type = "button"; verify.className = "crypto-v2-button";
      verify.textContent = "SAS/QRで照合";
      verify.addEventListener("click", () =>
        showSasVerification(member.userId).catch(error => showError(error)));
      row.append(verify);
    }
    if (member.userId !== currentUser.userId && activeConversation.myRole === "owner" &&
        member.role !== "owner") {
      const remove = document.createElement("button");
      remove.type = "button"; remove.className = "crypto-v2-button";
      remove.textContent = "除外";
      remove.addEventListener("click", async () => {
        if (!confirm(translateText("@" + member.userId + " をグループから除外しますか？以後のメッセージは読めなくなります。"))) return;
        try {
          await api("/api/conversations/" + activeConversation.id + "/members/" +
            encodeURIComponent(member.userId), { method: "DELETE" });
          await refreshActiveGroupMembers(); renderGroupPanel(); updateSend();
          toast("@" + member.userId + " を除外しました。");
        } catch (error) { showError(error); }
      });
      row.append(remove);
    }
    el.groupPanel.append(row);
  }
  if (activeConversation.myRole === "owner") {
    const memberIds = new Set(activeGroupMembers.map(member => member.userId));
    const candidates = knownContacts.filter(contact => !memberIds.has(contact.userId));
    if (candidates.length) {
      const select = document.createElement("select");
      select.setAttribute("aria-label", "招待する連絡先");
      for (const contact of candidates) {
        const option = document.createElement("option");
        option.value = contact.userId; option.textContent = "@" + contact.userId;
        select.append(option);
      }
      const invite = document.createElement("button");
      invite.type = "button"; invite.className = "crypto-v2-button";
      invite.textContent = "招待する";
      invite.addEventListener("click", async () => {
        try {
          await api("/api/conversations/" + activeConversation.id + "/members",
            { method: "POST", body: { userId: select.value } });
          await refreshActiveGroupMembers(); renderGroupPanel();
          toast("@" + select.value + " を招待しました。本人の承認後に参加します。");
        } catch (error) { showError(error); }
      });
      const inviteRow = document.createElement("div");
      inviteRow.className = "group-member-row";
      inviteRow.append(select, invite);
      el.groupPanel.append(inviteRow);
    }
    const rename = document.createElement("button");
    rename.type = "button"; rename.className = "crypto-v2-button";
    rename.textContent = "グループ名を変更";
    rename.addEventListener("click", async () => {
      const title = window.prompt(translateText("新しいグループ名（サーバーに見えます）"),
        activeConversation.title || "");
      if (title === null) return;
      try {
        await api("/api/conversations/" + activeConversation.id + "/title",
          { method: "PATCH", body: { title } });
        activeConversation.title = title.trim() || null;
        el.chatTitle.textContent = groupTitle(activeConversation);
        await refreshSidebar();
      } catch (error) { showError(error); }
    });
    el.groupPanel.append(rename);
  }
  const leave = document.createElement("button");
  leave.type = "button"; leave.className = "crypto-v2-button";
  leave.textContent = "グループを退出";
  leave.addEventListener("click", async () => {
    if (!confirm(translateText("このグループを退出しますか？"))) return;
    try {
      await api("/api/conversations/" + activeConversation.id + "/members/" +
        encodeURIComponent(currentUser.userId), { method: "DELETE" });
      activeConversation = null; activeGroupMembers = []; activeGroupUnverified = [];
      el.groupPanel.hidden = true;
      el.chatTitle.textContent = "個別チャットを選択";
      el.chatSubtitle.textContent = "連絡先を選択してください";
      welcome("グループを退出しました", "別の会話を選択してください。");
      await refreshSidebar(); updateSend();
    } catch (error) { showError(error); }
  });
  el.groupPanel.append(leave);
  el.groupPanel.hidden = false;
}
async function isPeerIdentityTrustedForAutomaticCrypto(peerUserId) {
  // The coordinator only invokes this callback for authenticated, explicitly approved contacts.
  const peer = await api("/api/keys/" + encodeURIComponent(peerUserId));
  if (!peer.identitySigningPublicKey || !peer.identityKeySignature) {
    throw appError("IDENTITY_KEY_LEGACY_FORMAT", "相手の署名付きアカウント鍵がありません。");
  }
  const signingKey = await crypto.subtle.importKey("raw", fromB64(peer.identitySigningPublicKey), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const proofValid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" }, signingKey, fromB64(peer.identityKeySignature),
    identityProofMessage(peerUserId, peer.identityPublicKey)
  );
  if (!proofValid) throw appError("IDENTITY_KEY_SIGNATURE_INVALID", "相手の公開鍵署名を検証できません。");

  const ownRecord = await storedIdentity(currentUser.userId);
  const peerPins = { ...(ownRecord?.peerPins || {}) };
  const verifiedPeerPins = { ...(ownRecord?.verifiedPeerPins || {}) };
  if (peerPins[peerUserId] && peerPins[peerUserId] !== peer.identitySigningPublicKey) {
    if (activeConversation?.peerUserId === peerUserId) {
      await showPeerKeyChangeVerification(peerUserId, peer, peerPins[peerUserId]);
    }
    throw appError("IDENTITY_SIGNING_KEY_CHANGED", "相手の署名鍵変更を検出しました。別経路で指紋を確認するまで鍵交換を停止しています。");
  }

  let changed = false;
  if (!peerPins[peerUserId]) {
    peerPins[peerUserId] = peer.identitySigningPublicKey;
    changed = true;
  }
  // First-use TOFU pin only. verifiedPeerPins is reserved for keys confirmed
  // through out-of-band fingerprint comparison (confirmPeerFingerprint), so a
  // malicious server cannot get a substituted key marked as verified.
  if (changed) await saveIdentity(currentUser.userId, { ...ownRecord, peerPins, verifiedPeerPins });

  if (activeConversation?.peerUserId === peerUserId) {
    activePeerSigningKey = peer.identitySigningPublicKey;
    activePeerIdentityTrusted = verifiedPeerPins[peerUserId] === peer.identitySigningPublicKey;
    // Routine fingerprints and trust labels are intentionally hidden from the chat view.
    // Key-change verification still appears when a pinned key changes.
  }
  // Only an out-of-band verified pin (SAS/QR/fingerprint) counts as trusted
  // for automatic key exchange. The TOFU peerPin alone must never approve.
  return verifiedPeerPins[peerUserId] === peer.identitySigningPublicKey;
}

async function runAutomaticCryptoMaintenance({ force = false } = {}) {
  if (!currentUser || !cryptoV2Ready || (cryptoV2Mode === "off" && !force) || !cryptoV2Module || cryptoMaintenanceInFlight) return [];
  cryptoMaintenanceInFlight = true;
  try {
    const [contactsData, conversationsData] = await Promise.all([
      api("/api/contacts"),
      api("/api/conversations")
    ]);
    const conversations = conversationsData.conversations || [];
    for (const conversation of conversations) {
      if (conversation.kind !== "group" || conversation.my_state !== "active") continue;
      try {
        const detail = await api("/api/conversations/" + conversation.id + "/members");
        conversation.participantUserIds = (detail.members || [])
          .filter(member => member.state === "active")
          .map(member => member.userId);
      } catch { conversation.participantUserIds = []; }
    }
    const outcomes = await runAutomaticCryptoKeyExchange({
      userId: currentUser.userId,
      contacts: contactsData.contacts || [],
      conversations,
      crypto: cryptoV2Module,
      isPeerTrusted: isPeerIdentityTrustedForAutomaticCrypto,
      onError: (error, conversation) => {
        console.warn("SecureChat automatic key exchange failed:", error?.code || "CRYPTO_AUTO_EXCHANGE_FAILED");
        if (activeConversation?.id === conversation?.id) {
          cryptoV2StatusMessage = "自動鍵交換を再試行します: " + (error?.code || "CRYPTO_AUTO_EXCHANGE_FAILED");
          updateCryptoV2Controls();
        }
      }
    });
    const active = outcomes.find(item => item.conversationId === activeConversation?.id);
    if (active?.mode && activeConversation) {
      const previousVersion = activeProtocolVersion;
      activeCryptoMode = active.mode;
      activeProtocolVersion = Number(active.mode.protocolVersion || 1);
      if (activeProtocolVersion === 2) {
        cryptoV2StatusMessage = "前方秘匿性v2有効 — ユーザー間の端末鍵交換とメッセージ鍵更新は自動です。";
        if (previousVersion !== 2) await loadMessages(true);
      } else {
        cryptoV2StatusMessage = active.mode.approvedByMe
          ? "この端末のV2移行準備は完了しました。相手側の準備を自動で待機しています。"
          : "承認済み連絡先を確認し、V2鍵交換を自動で準備しています。";
      }
      updateCryptoV2Controls();
      updateSend();
    } else if (active?.status === "identity-unverified" && activeConversation) {
      if (activeConversation.kind === "group") {
        activeGroupUnverified = active.unverified || [];
        cryptoV2StatusMessage = "未照合メンバーがいるため送信を保留しています: " +
          activeGroupUnverified.map(userId => "@" + userId).join("、") +
          "（SAS/QR照合が必要です）";
        renderGroupPanel();
      } else {
        cryptoV2StatusMessage = "本人確認が完了するまで、この相手との自動鍵交換を保留しています。";
      }
      updateCryptoV2Controls();
      updateSend();
    }
    return outcomes;
  } finally {
    cryptoMaintenanceInFlight = false;
  }
}

async function initializeCryptoV2IfEnabled() {
  cryptoV2InitializationError=null;
  cryptoV2Ready=false;
  cryptoV2Module=null;
  activeProtocolVersion=1;
  try {
    const status=await api("/api/crypto/status");
    cryptoV2Mode = typeof status.mode === "string" ? status.mode : (status.enabled ? "required" : "off");
    cryptoV2Required = status.forwardSecrecyRequired === true;
    if(!status.enabled) {
      cryptoV2StatusMessage="前方秘匿性v2はサーバー側で無効です。";
      updateCryptoV2Controls();
      return;
    }
    const ownRecord=await storedIdentity(currentUser.userId);
    if(!ownRecord?.signingPrivateKey || !identitySigningPublicKey) {
      throw appError("CRYPTO_IDENTITY_REQUIRED","アカウント署名鍵をこの端末で使用できません。");
    }
    cryptoV2Module=await import("/crypto-v2.bundle.js?v=20261223-cache1");
    await cryptoV2Module.initializeCryptoV2({
      userId:currentUser.userId,
      internalUserId:currentUser.id,
      signingPrivateKey:ownRecord.signingPrivateKey,
      authorizeDevice:authorizeCryptoDevice
    });
    const deviceState=await cryptoV2Module.getCryptoDeviceState(currentUser.userId);
    if(!deviceState?.initialized || !deviceState.deviceId) {
      throw appError("CRYPTO_DEVICE_REGISTRATION_INCOMPLETE","端末鍵は生成されましたが、サーバー上の端末登録を確認できませんでした。通信状態と端末登録状態を確認してください。");
    }
    cryptoV2Ready=true;
    cryptoV2StatusMessage="この端末のv2暗号鍵を準備しました。端末ID: "+deviceState.deviceId;
  } catch(error) {
    if(cryptoV2Module?.closeCryptoV2 && currentUser) {
      try { await cryptoV2Module.closeCryptoV2(currentUser.userId); } catch {}
    }
    cryptoV2Module=null;
    cryptoV2Ready=false;
    if(error.code==="CRYPTO_V2_DISABLED") {
      cryptoV2InitializationError=null;
      cryptoV2Mode="off";
      cryptoV2Required=false;
      cryptoV2StatusMessage="前方秘匿性v2は現在無効です（安全確認中）。";
    } else {
      cryptoV2InitializationError={
        code: typeof error?.code==="string" ? error.code : "CRYPTO_INIT_ERROR",
        message: typeof error?.message==="string" && error.message ? error.message : "v2端末の初期化に失敗しました。"
      };
      cryptoV2StatusMessage="v2端末の初期化に失敗しました: "+cryptoV2InitializationError.code+" — "+cryptoV2InitializationError.message;
      console.error("SecureChat crypto v2 initialization failed:",cryptoV2InitializationError.code);
    }
  }
  updateCryptoV2Controls();
}
async function retryCryptoDeviceInitialization() {
  if(!currentUser || !identityPrivateKey || cryptoV2Ready || !navigator.onLine)return false;
  await initializeCryptoV2IfEnabled();
  if(!cryptoV2Ready)return false;
  if(el.identitySetupPanel)el.identitySetupPanel.hidden=true;
  if(el.identityRetryPassword)el.identityRetryPassword.value="";
  await runAutomaticCryptoMaintenance({force:true});
  updateSend();
  return true;
}
function updateCryptoV2Controls() {
  if(el.cryptoV2Status)el.cryptoV2Status.textContent=translateText(cryptoV2StatusMessage);
  // Do not replace a concrete device-initialization failure with the generic
  // V2 migration notice; the actual cause is needed to recover safely.
  if(cryptoV2InitializationError) return;
  if(el.cryptoV2Status && cryptoV2Required && activeProtocolVersion!==2) {
    el.cryptoV2Status.textContent=translateText(activeCryptoMode.approvedByMe
      ? "この会話はv2への移行待ちです。既存v1メッセージは閲覧できますが、移行が完了するまで新規送信はできません。"
      : activeCryptoMode.approvedByPeer
        ? "相手側の端末確認が完了しています。v2への移行処理を待っています。既存v1メッセージは閲覧できますが、新規送信はできません。"
        : "この会話はv2への移行待ちです。双方の端末登録と鍵交換が完了するまで新規送信はできません。");
  } else if(el.cryptoV2Status && activeProtocolVersion===2) {
    el.cryptoV2Status.textContent=translateText("前方秘匿性v2有効 — Olm Double Ratchetで鍵配送、Megolm鍵は1メッセージごとに更新");
  }
}
async function refreshCryptoConversationMode() {
  activeProtocolVersion=1;
  activeCryptoMode={protocolVersion:1,approvedByMe:false,approvedByPeer:false};
  if(!activeConversation) {
    updateCryptoV2Controls();
    updateSend();
    return;
  }
  if(!cryptoV2Ready) {
    try {
      const mode=await api("/api/crypto/conversations/"+encodeURIComponent(activeConversation.id)+"/mode");
      activeCryptoMode=mode;
      activeProtocolVersion=Number(mode.protocolVersion||1);
      if(activeProtocolVersion===2) {
        cryptoV2StatusMessage="この会話は前方秘匿性v2です。このタブでは端末鍵を開けていないため送信・復号できません。端末を使用中のタブへ戻るか、先にそのタブを閉じてから再ログインしてください。";
      }
    } catch(error) {
      activeProtocolVersion=1;
      if(error.code!=="CRYPTO_V2_DISABLED") {
        cryptoV2StatusMessage="前方秘匿性v2状態を確認できません: "+(error.code||"CRYPTO_STATUS_ERROR");
      }
    }
    updateCryptoV2Controls();
    updateSend();
    return;
  }
  try {
    const mode=await cryptoV2Module.getConversationCryptoMode(currentUser.userId,activeConversation.id);
    activeCryptoMode=mode;
    activeProtocolVersion=Number(mode.protocolVersion||1);
    if(activeProtocolVersion===2) {
      await cryptoV2Module.prepareEncryptedConversation(currentUser.userId,activeConversation.id,
        activeConversation.kind==="group" ? activeGroupParticipantIds() : activeConversation.peerUserId);
      cryptoV2StatusMessage=activeConversation.kind==="group" && activeGroupUnverified.length
        ? "未照合メンバーがいるため送信を保留しています: "+activeGroupUnverified.map(u=>"@"+u).join("、")
        : "前方秘匿性v2有効 — 信頼済み端末間でMegolm鍵を共有します。";
    } else if(mode.approvedByMe) {
      cryptoV2StatusMessage="この端末の確認が完了しています。相手側の端末登録と鍵交換を待っています。";
    } else if(mode.approvedByPeer) {
      cryptoV2StatusMessage="相手側の端末確認が完了しています。この端末の鍵交換を待っています。";
    } else {
      cryptoV2StatusMessage="双方の端末登録と鍵交換を準備しています。";
    }
  } catch(error) {
    cryptoV2StatusMessage="前方秘匿性v2状態を確認できません: "+(error.code||"CRYPTO_STATUS_ERROR");
    activeProtocolVersion=1;
  }
  updateCryptoV2Controls();
}
async function maybeAutoApproveCryptoV2ForActiveConversation() {
  const conversation=activeConversation;
  if(!cryptoV2Ready || !cryptoV2Module || !conversation || conversation.kind==="group" ||
     !activePeerIdentityTrusted || activeProtocolVersion===2) return;
  const key=conversation.id;
  if(autoV2ApprovalInFlight.has(key)) return;
  autoV2ApprovalInFlight.add(key);
  try {
    const result=await cryptoV2Module.approveAndPrepareConversation(
      currentUser.userId,conversation.id,conversation.peerUserId
    );
    if(!activeConversation || activeConversation.id!==conversation.id) return;
    activeCryptoMode=result;
    activeProtocolVersion=Number(result.protocolVersion||1);
    if(activeProtocolVersion===2) {
      cryptoV2StatusMessage="前方秘匿性v2が自動で有効になりました。鍵交換・メッセージ鍵の更新も自動で行われます。";
      await loadMessages(true);
    } else {
      cryptoV2StatusMessage="この端末の本人確認が完了しました。相手の本人確認後、前方秘匿性v2と鍵交換が自動で有効になります。";
    }
  } catch(error) {
    cryptoV2StatusMessage="前方秘匿性v2の自動鍵交換に失敗しました: "+(error.code||"CRYPTO_AUTO_EXCHANGE_FAILED");
    showError(error,"前方秘匿性v2の自動鍵交換に失敗しました: ");
  } finally {
    autoV2ApprovalInFlight.delete(key);
    if(activeConversation?.id===key) {
      updateCryptoV2Controls();
      updateSend();
    }
  }
}

async function registerPortableIdentity(portable,previousRecord=null) {
  let previousIdentitySigningPublicKey=null,identityTransitionSignature=null;
  if(previousRecord?.signingPrivateKey && previousRecord?.signingPublicKey) {
    previousIdentitySigningPublicKey=previousRecord.signingPublicKey;
    const transitionMessage=new TextEncoder().encode(
      "SecureChat identity-key-transition:v1\n"+currentUser.userId+"\n"+
      previousIdentitySigningPublicKey+"\n"+portable.identityPublicKey+"\n"+portable.identitySigningPublicKey
    );
    identityTransitionSignature=toB64(new Uint8Array(await crypto.subtle.sign(
      {name:"ECDSA",hash:"SHA-256"},previousRecord.signingPrivateKey,transitionMessage
    )));
  }
  await api("/api/keys",{method:"PUT",body:{
    identityPublicKey:portable.identityPublicKey,
    identitySigningPublicKey:portable.identitySigningPublicKey,
    identityKeySignature:portable.identityKeySignature,
    identityBackup:portable.identityBackup,
    ...(previousIdentitySigningPublicKey?{previousIdentitySigningPublicKey,identityTransitionSignature}:{})
  }});
  await saveIdentity(currentUser.userId,portable.record);
  setIdentityRecord(portable.record);
}
async function preserveLegacyLocalIdentity(saved,remote) {
  if(!saved?.privateKey || saved.publicKey!==remote.identityPublicKey) {
    throw appError("IDENTITY_LEGACY_DEVICE_REQUIRED","この暗号鍵は旧形式です。鍵を持つ元の端末でログインしてください。新しい端末で鍵を作り直すと、既存の会話を復号できなくなります。");
  }
  let signingPrivateKey=saved.signingPrivateKey;
  let signingPublicKey=saved.signingPublicKey;
  if(!signingPrivateKey || !signingPublicKey) {
    if(remote.identitySigningPublicKey) {
      throw appError("IDENTITY_LEGACY_DEVICE_KEY_MISSING","サーバーには署名鍵がありますが、この端末に対応する秘密鍵がありません。元の端末・ブラウザーデータを保持してください。");
    }
    const pair=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
    signingPublicKey=toB64(new Uint8Array(await crypto.subtle.exportKey("raw",pair.publicKey)));
    const privateJwk=await crypto.subtle.exportKey("jwk",pair.privateKey);
    signingPrivateKey=await crypto.subtle.importKey("jwk",privateJwk,{name:"ECDSA",namedCurve:"P-256"},false,["sign"]);
  }
  if(remote.identitySigningPublicKey && remote.identitySigningPublicKey!==signingPublicKey) {
    throw appError("IDENTITY_KEY_CONFLICT","この端末の署名秘密鍵とサーバーの登録情報が一致しません。鍵を上書きせず、元の端末データを保持してください。");
  }
  const record={
    ...saved,privateKey:saved.privateKey,publicKey:saved.publicKey,
    signingPrivateKey,signingPublicKey,peerPins:saved.peerPins||{},verifiedPeerPins:saved.verifiedPeerPins||{},legacyLocalOnly:true
  };
  // Save the non-exportable legacy ECDH key and its signer before contacting
  // the server, so a network interruption cannot strand the one-time upgrade.
  await saveIdentity(currentUser.userId,record);
  if(!remote.identitySigningPublicKey) {
    const challenge=await api("/api/keys/legacy-challenge",{method:"POST",body:{}});
    if(challenge.identityPublicKey!==saved.publicKey) {
      throw appError("IDENTITY_KEY_CONFLICT","この端末の旧暗号鍵とサーバーの鍵が一致しません。");
    }
    const serverPublicKey=await crypto.subtle.importKey(
      "raw",fromB64Url(challenge.serverPublicKey),{name:"ECDH",namedCurve:"P-256"},false,[]
    );
    const shared=await crypto.subtle.deriveBits({name:"ECDH",public:serverPublicKey},saved.privateKey,256);
    const proofKey=await crypto.subtle.importKey("raw",shared,{name:"HMAC",hash:"SHA-256"},false,["sign"]);
    const proofMessage=new TextEncoder().encode(
      "SecureChat legacy-identity-possession:v1\\n"+currentUser.userId+"\\n"+
      challenge.challengeId+"\\n"+saved.publicKey+"\\n"+challenge.challenge
    );
    const possessionProof=await crypto.subtle.sign("HMAC",proofKey,proofMessage);
    await api("/api/keys",{method:"PUT",body:{
      identityPublicKey:saved.publicKey,
      identitySigningPublicKey:signingPublicKey,
      identityKeySignature:toB64(new Uint8Array(await crypto.subtle.sign(
        {name:"ECDSA",hash:"SHA-256"},signingPrivateKey,
        identityProofMessage(currentUser.userId,saved.publicKey)
      ))),
      legacyUpgrade:{challengeId:challenge.challengeId,proof:toB64(new Uint8Array(possessionProof))}
    }});
  } else {
    const verifyKey=await crypto.subtle.importKey("raw",fromB64(signingPublicKey),{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
    const proofValid=await crypto.subtle.verify(
      {name:"ECDSA",hash:"SHA-256"},verifyKey,fromB64(remote.identityKeySignature),
      identityProofMessage(currentUser.userId,saved.publicKey)
    );
    if(!proofValid) throw appError("IDENTITY_KEY_SIGNATURE_INVALID","旧形式鍵の署名を検証できません。安全のため接続を中止しました。");
  }
  await saveIdentity(currentUser.userId,record);
  setIdentityRecord(record);
  el.fingerprint.hidden=false;
  el.fingerprint.textContent="旧形式の暗号鍵を、この端末に保存されている秘密鍵を維持したまま署名付き形式へ移行しました。\nこの鍵は旧端末内のみで利用できます。暗号化バックアップは作成されていないため、サイトデータを削除したり別端末でログインしたりしないでください。";
}
async function ensureIdentity(password=null) {
  const saved=await storedIdentity(currentUser.userId);
  let remote=await api("/api/keys/backup");
  if(remote.identityRegistered && !remote.backupAvailable &&
     saved?.privateKey && saved.publicKey===remote.identityPublicKey &&
     (!remote.identitySigningPublicKey || remote.identityMode==="legacy-local-only")) {
    await preserveLegacyLocalIdentity(saved,remote);
    return;
  }
  if(remote.identityMode==="legacy-local-only" &&
     (!saved?.privateKey || saved.publicKey!==remote.identityPublicKey)) {
    throw appError("IDENTITY_LEGACY_DEVICE_REQUIRED","このアカウントの旧形式鍵は元の端末にのみ保存されています。元の端末とブラウザーのサイトデータを保持して利用してください。新しい端末では鍵を復元できません。");
  }
  if(remote.backupAvailable) {
    if(!password) {
      if(saved?.privateKey && saved.publicKey===remote.identityPublicKey &&
         saved.signingPublicKey===remote.identitySigningPublicKey) {
        setIdentityRecord(saved);
        return;
      }
      throw appError("IDENTITY_BACKUP_PASSWORD_REQUIRED","暗号鍵を同期するため、パスワードを入力して再ログインしてください。");
    }
    const restored=await decryptIdentityBackup(remote.backup,password);
    if(restored.publicKey!==remote.identityPublicKey || restored.signingPublicKey!==remote.identitySigningPublicKey) {
      throw appError("IDENTITY_BACKUP_INVALID","バックアップの公開鍵がサーバー登録情報と一致しません。");
    }
    const {backupPayload,...restoredIdentity}=restored;
    const record={...restoredIdentity,peerPins:saved?.peerPins||{},verifiedPeerPins:saved?.verifiedPeerPins||{}};
    await saveIdentity(currentUser.userId,record);
    setIdentityRecord(record);
    return;
  }

  if(remote.identityRegistered && saved?.privateKey &&
     saved.publicKey===remote.identityPublicKey &&
     remote.identitySigningPublicKey &&
     saved.signingPublicKey===remote.identitySigningPublicKey) {
    // This legacy local CryptoKey is non-exportable. Do not silently rotate it
    // merely to manufacture a backup: v1 conversation keys depend on this root.
    // Keep the original device usable and require an explicit migration design.
    setIdentityRecord(saved);
    return;
  }

  if(remote.identityRegistered && !saved?.privateKey) {
    // A second device must never create and silently overwrite a different identity.
    // Retry once to cover two devices reaching the setup endpoint at nearly the same time.
    await new Promise(resolve=>setTimeout(resolve,400));
    remote=await api("/api/keys/backup");
    if(remote.backupAvailable && password) {
      const restored=await decryptIdentityBackup(remote.backup,password);
      if(restored.publicKey!==remote.identityPublicKey || restored.signingPublicKey!==remote.identitySigningPublicKey) {
        throw appError("IDENTITY_BACKUP_INVALID","バックアップの公開鍵がサーバー登録情報と一致しません。");
      }
      const {backupPayload,...restoredIdentity}=restored;
      const record={...restoredIdentity,peerPins:{},verifiedPeerPins:{}};
      await saveIdentity(currentUser.userId,record);setIdentityRecord(record);return;
    }
    const isLegacyLocalOnly=remote.identityMode==="legacy-local-only" || !remote.identitySigningPublicKey;
    throw appError(isLegacyLocalOnly?"IDENTITY_LEGACY_DEVICE_REQUIRED":"IDENTITY_BACKUP_SETUP_REQUIRED",isLegacyLocalOnly?"この旧形式鍵は元の端末にのみ保存されています。元の端末でSecureChatを更新してログインしてください。ブラウザーのサイトデータを削除しないでください。":"このアカウントの暗号鍵は別端末にあります。元の端末で再ログインして同期バックアップを作成してください。");
  }
  if(!password) {
    throw appError("IDENTITY_BACKUP_PASSWORD_REQUIRED","複数端末同期の初期設定にはパスワードの再入力が必要です。");
  }
  if(remote.identityRegistered && saved?.privateKey &&
     (saved.publicKey!==remote.identityPublicKey || saved.signingPublicKey!==remote.identitySigningPublicKey)) {
    throw appError("IDENTITY_KEY_CONFLICT","サーバーの暗号鍵とこの端末の鍵が異なります。以前の端末で鍵が上書きされている可能性があります。安全のため自動上書きを停止しました。");
  }

  const portable=await createPortableIdentity(password,saved?.peerPins||{});
  try {
    await registerPortableIdentity(portable,remote.identityRegistered?saved:null);
  } catch(error) {
    if(error.code==="IDENTITY_KEY_CONFLICT") {
      const latest=await api("/api/keys/backup");
      if(latest.backupAvailable) {
        const restored=await decryptIdentityBackup(latest.backup,password);
        if(restored.publicKey!==latest.identityPublicKey || restored.signingPublicKey!==latest.identitySigningPublicKey) {
          throw appError("IDENTITY_BACKUP_INVALID","バックアップの公開鍵がサーバー登録情報と一致しません。");
        }
        const {backupPayload,...restoredIdentity}=restored;
        const record={...restoredIdentity,peerPins:saved?.peerPins||{},verifiedPeerPins:saved?.verifiedPeerPins||{}};
        await saveIdentity(currentUser.userId,record);setIdentityRecord(record);return;
      }
    }
    throw error;
  }
}
async function showPeerKeyChangeVerification(peerUserId,peer,previousSigningPublicKey) {
  const fingerprint=await publicKeyFingerprint(peer.identitySigningPublicKey);
  el.fingerprint.replaceChildren();
  const heading=document.createElement("strong");
  heading.textContent="@"+peerUserId+" の署名鍵が変更されています";
  const explanation=document.createElement("p");
  explanation.textContent="安全のため接続を停止しました。相手本人と電話など別の安全な経路で照合し、相手のSecureChat画面に表示される「あなた」のSHA-256指紋と下の新しい指紋が完全一致した場合だけ承認してください。";
  const value=document.createElement("p");
  value.textContent="新しい署名鍵のSHA-256指紋:\n"+fingerprint;
  const label=document.createElement("label");
  label.textContent="別経路で相手から受け取った指紋を入力";
  const input=document.createElement("input");
  input.type="text";input.autocomplete="off";input.spellcheck=false;input.maxLength=128;
  input.placeholder="例: 1A2B 3C4D ...";
  const button=document.createElement("button");
  button.type="button";button.textContent="指紋を照合してこの鍵を承認";
  const status=document.createElement("p");
  status.setAttribute("role","status");
  button.addEventListener("click",async()=>{
    if(!fingerprintsMatch(input.value,fingerprint)) {
      status.textContent="指紋が一致しません。承認は行われていません。";
      return;
    }
    button.disabled=true;
    try {
      const latest=await api("/api/keys/"+encodeURIComponent(peerUserId));
      if(latest.identityPublicKey!==peer.identityPublicKey ||
         latest.identitySigningPublicKey!==peer.identitySigningPublicKey) {
        throw appError("IDENTITY_KEY_CHANGED_AGAIN","照合中に相手の鍵が再変更されました。もう一度指紋を確認してください。");
      }
      const verifyKey=await crypto.subtle.importKey("raw",fromB64(latest.identitySigningPublicKey),{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
      const proofValid=await crypto.subtle.verify(
        {name:"ECDSA",hash:"SHA-256"},verifyKey,fromB64(latest.identityKeySignature),
        identityProofMessage(peerUserId,latest.identityPublicKey)
      );
      if(!proofValid)throw appError("IDENTITY_KEY_SIGNATURE_INVALID","相手の公開鍵署名を検証できません。");
      const ownRecord=await storedIdentity(currentUser.userId);
      const peerPins={...(ownRecord?.peerPins||{})};
      const currentPin=peerPins[peerUserId]||null;
      if(currentPin!==previousSigningPublicKey) {
        throw appError("IDENTITY_PIN_CHANGED","保存済みの指紋が別の操作で更新されました。ページを再読み込みしてください。");
      }
      peerPins[peerUserId]=latest.identitySigningPublicKey;
      const verifiedPeerPins={...(ownRecord?.verifiedPeerPins||{}),[peerUserId]:latest.identitySigningPublicKey};
      await saveIdentity(currentUser.userId,{...ownRecord,peerPins,verifiedPeerPins});
      activePeerIdentityTrusted=true;
      activePeerSigningKey=latest.identitySigningPublicKey;
      el.fingerprint.textContent="署名鍵の指紋を別経路で照合して承認しました。\n相手: "+fingerprint+"\nこの承認はこの端末にだけ保存されます。";
      updateCryptoV2Controls();
      activeKey=null;
      if(activeConversation?.peerUserId===peerUserId) {
        await maybeAutoApproveCryptoV2ForActiveConversation();
        await loadMessages(true);
      }
      updateSend();
    } catch(error) {
      status.textContent=formatError(error);
      button.disabled=false;
    }
  });
  label.append(input);
  el.fingerprint.append(heading,explanation,value,label,button,status);
  el.fingerprint.hidden=false;
}
function renderPeerFingerprintPanel(peerUserId,ownFingerprint,peerFingerprint,peer) {
  const verified=activePeerIdentityTrusted;
  el.fingerprint.replaceChildren();
  const heading=document.createElement("strong");
  heading.textContent="アカウント署名鍵の指紋";
  const own=document.createElement("p");
  own.textContent="あなた: "+ownFingerprint;
  const remote=document.createElement("p");
  remote.textContent="@"+peerUserId+": "+peerFingerprint;
  const status=document.createElement("p");
  status.textContent=verified
    ? "招待承認済み連絡先として信頼済み（このブラウザーのみ）。鍵変更時は再確認が必要です"
    : "未信頼 — 承認済み連絡先の初回鍵を確認できていません。";
  const button=document.createElement("button");
  button.type="button";
  button.className="crypto-v2-button";
  button.textContent=verified?"連絡先確認済み":"指紋を別経路で確認して信頼";
  button.disabled=verified;
  button.addEventListener("click",async()=>{
    button.disabled=true;
    try {
      const success=await confirmPeerFingerprint(peerUserId,peer);
      if(success) {
        activePeerIdentityTrusted=true;
        status.textContent="指紋を別経路で確認済み（このブラウザーのみ）";
        button.textContent="本人確認済み";
        updateCryptoV2Controls();
        await maybeAutoApproveCryptoV2ForActiveConversation();
      } else button.disabled=false;
    } catch(error) {
      showError(error);
      button.disabled=false;
    }
  });
  el.fingerprint.append(heading,own,remote,status,button);
  el.fingerprint.hidden=false;
}
async function deriveKey(conversationId,peerUserId) {
  if(activeKey && activeConversation && activeConversation.id===conversationId)return activeKey;
  const peer=await api("/api/keys/"+encodeURIComponent(peerUserId));
  if(!peer.identitySigningPublicKey || !peer.identityKeySignature) {
    throw appError("IDENTITY_KEY_LEGACY_FORMAT","相手の公開鍵は旧形式です。相手に元の端末でSecureChatを強制再読み込みしてからログインしてもらってください。元の端末のブラウザーデータを削除せず、旧形式鍵の移行完了後にもう一度接続してください。");
  }
  const signingKey=await crypto.subtle.importKey("raw",fromB64(peer.identitySigningPublicKey),{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
  const proofValid=await crypto.subtle.verify(
    {name:"ECDSA",hash:"SHA-256"},signingKey,fromB64(peer.identityKeySignature),
    identityProofMessage(peerUserId,peer.identityPublicKey)
  );
  if(!proofValid)throw appError("IDENTITY_KEY_SIGNATURE_INVALID","相手の公開鍵署名を検証できません。安全のため接続を中止しました。");
  if(!await isVerifiedContact(peerUserId)) {
    throw appError("CONTACT_APPROVAL_REQUIRED","連絡先として承認されていません。");
  }
  const ownRecord=await storedIdentity(currentUser.userId);
  const peerPins={...(ownRecord?.peerPins||{})};
  const verifiedPeerPins={...(ownRecord?.verifiedPeerPins||{})};
  const keyChanged=!!peerPins[peerUserId] && peerPins[peerUserId]!==peer.identitySigningPublicKey;
  if(keyChanged) {
    const previousSigningPublicKey=peerPins[peerUserId];
    let transitionValid=false;
    if(peer.previousIdentitySigningPublicKey===previousSigningPublicKey && peer.identityTransitionSignature) {
      const previousSigningKey=await crypto.subtle.importKey(
        "raw",fromB64(previousSigningPublicKey),{name:"ECDSA",namedCurve:"P-256"},false,["verify"]
      );
      const transitionMessage=new TextEncoder().encode(
        "SecureChat identity-key-transition:v1\n"+peerUserId+"\n"+
        previousSigningPublicKey+"\n"+peer.identityPublicKey+"\n"+peer.identitySigningPublicKey
      );
      transitionValid=await crypto.subtle.verify(
        {name:"ECDSA",hash:"SHA-256"},previousSigningKey,
        fromB64(peer.identityTransitionSignature),transitionMessage
      );
    }
    await showPeerKeyChangeVerification(peerUserId,peer,previousSigningPublicKey);
    throw appError(
      "IDENTITY_SIGNING_KEY_CHANGED",
      transitionValid
        ? "相手の署名鍵変更を検出しました。移行署名は有効ですが、新しい指紋を別経路で確認するまで接続を停止しています。"
        : "相手の署名鍵変更を検出しました。新しい指紋を別経路で確認するまで接続を停止しています。"
    );
  }
  let pinsChanged=false;
  if(!peerPins[peerUserId]) {
    peerPins[peerUserId]=peer.identitySigningPublicKey;
    pinsChanged=true;
  }
  // TOFU pin only; verifiedPeerPins requires fingerprint confirmation.
  if(pinsChanged)await saveIdentity(currentUser.userId,{...ownRecord,peerPins,verifiedPeerPins});
  activePeerSigningKey=peer.identitySigningPublicKey;
  activePeerIdentityTrusted=verifiedPeerPins[peerUserId]===peer.identitySigningPublicKey;
  // Normal trust status and local fingerprints are intentionally not shown in chat UI.
  // Key-change verification remains available through showPeerKeyChangeVerification().
  el.fingerprint.hidden=true;
  const pub=await crypto.subtle.importKey("raw",fromB64(peer.identityPublicKey),{name:"ECDH",namedCurve:"P-256"},false,[]);
  const bits=await crypto.subtle.deriveBits({name:"ECDH",public:pub},identityPrivateKey,256);
  const material=await crypto.subtle.importKey("raw",bits,"HKDF",false,["deriveKey"]);
  const salt=await crypto.subtle.digest("SHA-256",new TextEncoder().encode("SecureChat salt:"+conversationId));
  activeKey=await crypto.subtle.deriveKey({
    name:"HKDF",hash:"SHA-256",salt,
    info:new TextEncoder().encode("SecureChat E2EE prototype v1:"+conversationId)
  },material,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
  updateCryptoV2Controls();
  return activeKey;
}
async function encryptText(text,key) {
  const nonce=crypto.getRandomValues(new Uint8Array(12));
  const cipher=await crypto.subtle.encrypt({name:"AES-GCM",iv:nonce},key,new TextEncoder().encode(text));
  return {ciphertext:toB64(new Uint8Array(cipher)),nonce:toB64(nonce),algorithm:"AES-GCM-256"};
}
async function decryptText(message,key) {
  const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv:fromB64(message.nonce)},key,fromB64(message.ciphertext));
  return new TextDecoder().decode(plain);
}
function welcome(title,description) {
  el.list.replaceChildren();
  const card=document.createElement("div"); card.className="welcome-card";
  const h=document.createElement("h2"); h.textContent=title;
  const p=document.createElement("p"); p.textContent=description;
  card.append(h,p); el.list.append(card);
}
function appendMessage(text,senderId,createdAt,expiresAt,messageId="",senderLabel=null) {
  el.list.querySelector(".welcome-card")?.remove();
  const own=senderId===currentUser.id;
  const row=document.createElement("article"); row.className=own?"message-row own":"message-row";
  row.dataset.messageId=messageId;
  row.dataset.expiresAt=String(expiresAt);
  const avatar=document.createElement("div"); avatar.className="message-avatar";
  avatar.textContent=Array.from(own?currentUser.userId:(senderLabel||activeConversation.peerUserId||"U"))[0]||"U";
  const content=document.createElement("div"); content.className="message-content";
  const meta=document.createElement("div"); meta.className="message-meta";
  const name=document.createElement("span"); name.className="message-name";
  name.textContent=own?"あなた":(senderLabel||activeConversation.peerUserId);
  const stamp=document.createElement("time"); stamp.className="message-time";
  stamp.textContent=time(createdAt)+" · "+Math.max(0,Math.ceil((expiresAt-Date.now())/60000))+"分後に削除";
  const bubble=document.createElement("div"); bubble.className="message-bubble"; bubble.dataset.userContent="true"; bubble.textContent=text;
  meta.append(name,stamp); content.append(meta,bubble); row.append(avatar,content); el.list.append(row);
}
function setAuthMode(mode) {
  authMode=mode; const registering=mode==="register";
  el.loginTab.classList.toggle("active",!registering); el.registerTab.classList.toggle("active",registering);
  el.loginTab.setAttribute("aria-selected",String(!registering));
  el.registerTab.setAttribute("aria-selected",String(registering));
  el.title.textContent=registering?"アカウントを作成":"SecureChatへようこそ";
  el.description.textContent=registering?"新しいユーザーIDとパスワードを設定してください。":"アカウントにログインしてください。";
  el.submit.textContent=registering?"アカウントを作成":"ログイン";
  el.password.autocomplete=registering?"new-password":"current-password";
  el.password.minLength=registering?12:0;
  el.passwordHint.textContent=registering?"12〜128文字。長くて推測されにくいパスワードを使ってください。":"パスワードは大文字・小文字を区別します。";
  el.inviteCodeField.hidden=!registering;
  el.inviteCode.required=registering;
  el.error.textContent="";
}
function showAuth(message="") { el.gate.hidden=false; el.error.textContent=message; state("disconnected","ログインが必要です"); }
async function checkSession() {
  let r;
  try { r=await fetch("/api/auth/me",{credentials:"same-origin",cache:"no-store",headers:{Accept:"application/json"}}); }
  catch { throw appError("AUTH_NETWORK_ERROR","認証サーバーに接続できません。"); }
  if(!r.ok)throw appError("AUTH_SESSION_CHECK_FAILED","認証状態を確認できませんでした。");
  return r.json();
}
async function loadPublicAnnouncements() {
  if(!el.announcements || !el.announcementsList) return;
  try {
    const data=await api("/api/announcements");
    el.announcementsList.replaceChildren();
    for(const item of data.announcements||[]) {
      const article=document.createElement("article");
      article.className="public-announcement";
      const title=document.createElement("strong");title.dataset.userContent="true";title.textContent=item.title;
      const body=document.createElement("p");body.dataset.userContent="true";body.textContent=item.body;
      const stamp=document.createElement("time");stamp.textContent=new Intl.DateTimeFormat(getLocale()==="ja"?"ja-JP":"en-US",{dateStyle:"medium",timeStyle:"short"}).format(new Date(item.published_at));
      article.append(title,body,stamp);el.announcementsList.append(article);
    }
    el.announcements.hidden=!(data.announcements||[]).length;
  } catch { el.announcements.hidden=true; }
}
async function syncBrowserLocale() {
  const locale = getBrowserLocale();
  if (!currentUser || !locale) return;
  try {
    await api("/api/profile/locale", { method: "PUT", body: { locale } });
  } catch (error) {
    console.warn("SecureChat locale sync failed:", error?.code || "PROFILE_LOCALE_SYNC_FAILED");
  }
}
async function signIn(user,password=null) {
  const sessionState=await checkSession();
  user.isAdmin=!!sessionState.user?.isAdmin;
  user.mustChangePassword=!!sessionState.user?.mustChangePassword;
  user.avatarKey=sessionState.user?.avatarKey || user.avatarKey || "blue";
  currentUser=user;
  void syncBrowserLocale();
  if(location.hash.startsWith("#oauth=")) {
    try {
      const back=decodeURIComponent(location.hash.slice(7));
      if(back.startsWith("/oauth/authorize?")) { location.replace(back); return; }
    } catch {}
  }
  if(el.adminLink)el.adminLink.hidden=!user.isAdmin;
  const oauthConnectionsButton=document.querySelector("#oauth-connections-button");
  if(oauthConnectionsButton)oauthConnectionsButton.hidden=!user.isAdmin;
  if(!user.isAdmin){const oauthPanel=document.querySelector("#oauth-connections-panel");if(oauthPanel)oauthPanel.hidden=true;}
  if(el.deleteAccount)el.deleteAccount.hidden=!!user.isAdmin;
  if(user.isAdmin && user.mustChangePassword) {
    el.gate.hidden=true;
    el.passwordChangeGate.hidden=false;
    el.currentAdminPassword.focus();
    return;
  }
  el.passwordChangeGate.hidden=true;
  await loadPublicAnnouncements();
  let identitySetupFailure=null;
  try {
    await ensureIdentity(password);
  } catch(error) {
    // Authentication succeeded. Keep the account session available so a
    // second device can reach the app and see a precise recovery path. Never
    // replace or reset an unavailable legacy identity to make login appear
    // successful.
    identitySetupFailure=error;
    identityPrivateKey=null;
    identityPublicKey=null;
    identitySigningPublicKey=null;
    cryptoV2Ready=false;
    cryptoV2Module=null;
    cryptoV2InitializationError={
      code:typeof error?.code==="string"?error.code:"IDENTITY_SETUP_FAILED",
      message:typeof error?.message==="string"&&error.message?error.message:"この端末の暗号鍵を復元できませんでした。"
    };
    cryptoV2StatusMessage="ログイン済み・端末鍵未準備: "+cryptoV2InitializationError.code;
  }
  if(!identitySetupFailure) {
    await initializeCryptoV2IfEnabled();
    if(cryptoV2InitializationError) {
      identitySetupFailure=appError(cryptoV2InitializationError.code,cryptoV2InitializationError.message);
    }
  }
  await refreshSidebar();
  el.profile.textContent=user.userId;
  renderAvatar(el.avatar,user.avatarKey,Array.from(user.userId)[0]||"U");
  el.gate.hidden=true;
  el.form.reset();
  await refreshConnectionStatus();
  startAuthCheck();
  clearInterval(refreshTimer);
  // Only run account-wide device sync after the identity and local device
  // vault are confirmed ready. A failed crypto setup must not look like a
  // successful registration, and must remain retryable from the sidebar.
  if(!identitySetupFailure && cryptoV2Ready) {
    void runAutomaticCryptoMaintenance({force:true}).catch(error => {
      console.warn("SecureChat automatic device registration/sync failed:", error?.code || "CRYPTO_MAINTENANCE_ERROR");
      showError(error,"端末の自動登録・同期に失敗しました: ");
    });
  }
  if(identitySetupFailure) {
    if(el.identitySetupPanel)el.identitySetupPanel.hidden=false;
    if(el.identitySetupMessage)el.identitySetupMessage.textContent=formatError(identitySetupFailure);
    toast("ログインは成功しましたが、この端末の暗号鍵を準備できません。サイドバーの案内を確認してください。",9000);
  } else if(el.identitySetupPanel) {
    el.identitySetupPanel.hidden=true;
    if(el.identityRetryPassword)el.identityRetryPassword.value="";
  }
  void voiceCall?.start();
  startVerifySocket();
  refreshTimer=setInterval(()=>{
    const foreground=document.visibilityState==="visible" && document.hasFocus();
    // Keep unread polling active in background tabs. Browsers may throttle
    // hidden-tab timers, but this still allows Notification API alerts while
    // another tab or application is in the foreground.
    if(++unreadRefreshTick % 5 === 0) {
      refreshUnreadCounts().catch(()=>{});
    }
    if(foreground && ++cryptoMaintenanceTick % 60 === 0) {
      runAutomaticCryptoMaintenance().catch(error => {
        console.warn("SecureChat automatic crypto maintenance failed:", error?.code || "CRYPTO_MAINTENANCE_ERROR");
      });
    }
    if(foreground && ++invitationPollTick % 10 === 0) {
      pollContactInvitations().catch(()=>{});
    }
    if(foreground && ++connectionCheckTick % 30 === 0) {
      refreshConnectionStatus().catch(()=>{});
    }
    if(foreground && activeConversation && navigator.onLine) {
      const shouldPollMessages = ++messagePollTick % 3 === 0;
      const shouldRefreshMode = activeProtocolVersion!==2 && ++cryptoModeRefreshTick % 5 === 0;
      if(shouldRefreshMode) {
        refreshCryptoConversationMode()
          .then(()=>maybeAutoApproveCryptoV2ForActiveConversation())
          .then(()=>loadMessages(false))
          .catch(()=>{});
      } else if(shouldPollMessages) {
        loadMessages(false).catch(()=>{});
      }
    }
  },1000);
}
function startAuthCheck() {
  clearInterval(authTimer);
  authTimer=setInterval(async()=>{
    if(!navigator.onLine)return;
    try { const s=await checkSession(); if(!s.authenticated){voiceCall?.stop();stopVerifySocket();await closeCryptoV2Session();currentUser=null;identityPrivateKey=null;identityPublicKey=null;identitySigningPublicKey=null;activeConversation=null;activeKey=null;showAuth(formatError(appError("SESSION_EXPIRED","セッションの有効期限が切れました。再ログインしてください。")));} }
    catch {showError(appError("AUTH_RECHECK_FAILED","認証サーバーに接続できません。"));}
  },300000);
}
async function retryIdentitySetup() {
  if(!currentUser || !el.identityRetryPassword || !el.identityRetryButton)return;
  const password=el.identityRetryPassword.value;
  if(!password) {
    showError(appError("IDENTITY_BACKUP_PASSWORD_REQUIRED","バックアップを復元するため、アカウントパスワードを入力してください。"));
    return;
  }
  el.identityRetryButton.disabled=true;
  try {
    await ensureIdentity(password);
    await initializeCryptoV2IfEnabled();
    if(cryptoV2InitializationError) {
      throw appError(cryptoV2InitializationError.code,cryptoV2InitializationError.message);
    }
    if(!identityPrivateKey)throw appError("CRYPTO_IDENTITY_REQUIRED","アカウント秘密鍵を復元できませんでした。");
    el.identitySetupPanel.hidden=true;
    el.identitySetupMessage.textContent="";
    el.identityRetryPassword.value="";
    await runAutomaticCryptoMaintenance({force:true});
    updateSend();
    toast("この端末の鍵を復元し、端末登録と同期を開始しました。");
  } catch(error) {
    cryptoV2InitializationError={
      code:typeof error?.code==="string"?error.code:"IDENTITY_SETUP_FAILED",
      message:typeof error?.message==="string"?error.message:"端末鍵を復元できませんでした。"
    };
    cryptoV2StatusMessage="ログイン済み・端末鍵未準備: "+cryptoV2InitializationError.code;
    if(el.identitySetupMessage)el.identitySetupMessage.textContent=formatError(error);
    el.identitySetupPanel.hidden=false;
    showError(error);
  } finally {
    el.identityRetryPassword.value="";
    el.identityRetryButton.disabled=false;
    updateCryptoV2Controls();
    updateSend();
  }
}
async function submitAdminPasswordChange(event) {
  event.preventDefault();
  const currentPassword=el.currentAdminPassword.value;
  const newPassword=el.newAdminPassword.value;
  const confirmation=el.confirmAdminPassword.value;
  el.passwordChangeError.textContent="";
  if(Array.from(currentPassword).length<12 || Array.from(newPassword).length<12 || Array.from(newPassword).length>128) {
    setError(el.passwordChangeError,appError("PASSWORD_LENGTH_INVALID","現在と新しいパスワードは12〜128文字で入力してください。"));return;
  }
  if(newPassword!==confirmation) {setError(el.passwordChangeError,appError("PASSWORD_CONFIRMATION_MISMATCH","新しいパスワードが一致しません。"));return;}
  if(newPassword===currentPassword) {setError(el.passwordChangeError,appError("PASSWORD_UNCHANGED","現在とは異なるパスワードを設定してください。"));return;}
  el.passwordChangeSubmit.disabled=true;
  try {
    const backupState=await api("/api/keys/backup");
    let identityBackup=null;
    if(backupState.backupAvailable) {
      const restored=await decryptIdentityBackup(backupState.backup,currentPassword);
      identityBackup=await encryptIdentityBackup(restored.backupPayload,newPassword);
    }
    const result=await api("/api/auth/admin/change-password",{
      method:"POST",body:{currentPassword,newPassword,...(identityBackup?{identityBackup}:{})}
    });
    el.passwordChangeForm.reset();
    el.passwordChangeGate.hidden=true;
    await signIn(result.user,newPassword);
    toast("管理者パスワードを変更しました。次回の変更期限は90日後です。");
  } catch(error) {setError(el.passwordChangeError,error);}
  finally {el.passwordChangeSubmit.disabled=false;}
}
async function submitAuth(event) {
  event.preventDefault();
  const userId=el.user.value.trim(),password=el.password.value,registering=authMode==="register";
  el.error.textContent="";
  if(!/^[a-zA-Z0-9_]{3,32}$/.test(userId)){setError(el.error,appError("USER_ID_FORMAT_INVALID","ユーザーIDは半角英数字・アンダースコアの3〜32文字にしてください。"));return;}
  if(registering&&!el.inviteCode.value.trim()){setError(el.error,appError("INVITE_CODE_REQUIRED","招待コードを入力してください。"));return;}
  if(registering&&Array.from(password).length<12){setError(el.error,appError("PASSWORD_TOO_SHORT","パスワードは12文字以上にしてください。"));return;}
  if(!password||Array.from(password).length>128){setError(el.error,appError("PASSWORD_INVALID","パスワードを確認してください。"));return;}
  el.submit.disabled=true;
  try {
    const data=await api(registering?"/api/auth/register":"/api/auth/login",{method:"POST",body:registering?{userId,password,inviteCode:el.inviteCode.value.trim()}:{userId,password}});
    await signIn(data.user,password); toast(registering?"アカウントを作成しました。":"ログインしました。");
  } catch(e) {setError(el.error,e);}
  finally {el.submit.disabled=false;el.submit.textContent=authMode==="register"?"アカウントを作成":"ログイン";}
}
function showOtpCode(container, code, expiresAt, title="", message="") {
  if (!(container instanceof HTMLElement) || typeof code !== "string" || !/^[A-Za-z0-9_-]{40,64}$/.test(code)) {
    throw appError("INVITE_DISPLAY_INVALID", "招待コードの表示データが正しくありません。");
  }
  const panel = document.createElement("div");
  panel.className = "otp-code-panel";
  panel.setAttribute("role", "status");
  const heading = document.createElement("strong");
  heading.textContent = title || "アカウント招待コード";
  const value = document.createElement("div");
  value.className = "otp-code";
  value.textContent = code;
  value.setAttribute("aria-label", "招待コード");
  const copy = document.createElement("button");
  copy.type = "button";
  copy.textContent = "コードをコピー";
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(code);
      toast("招待コードをコピーしました。");
    } catch {
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(value);
      selection?.removeAllRanges();
      selection?.addRange(range);
      toast("コードを選択しました。長押ししてコピーしてください。");
    }
  });
  const details = document.createElement("span");
  const expiry = Number(expiresAt);
  const expiryText = Number.isFinite(expiry)
    ? new Date(expiry).toLocaleString("ja-JP", { dateStyle: "short", timeStyle: "short" })
    : "24時間以内";
  details.textContent = [message, "有効期限: " + expiryText].filter(Boolean).join(" ");
  panel.append(heading, value, copy, details);
  container.replaceChildren(panel);
}
async function issueRegistrationInvite() {
  if(!currentUser)return;
  el.registrationInviteButton.disabled=true;
  try {
    const invite=await api("/api/registration-invitations",{method:"POST",body:{}});
    showOtpCode(el.registrationInvite,invite.code,invite.expiresAt,"","24時間以内に共有してください。コードは1回だけ使用できます。");
    toast("アカウント招待コードを発行しました。");
  } catch(e) {showError(e);}
  finally {el.registrationInviteButton.disabled=false;}
}
async function deleteAccount() {
  if(!currentUser)return;
  const userId=currentUser.userId;
  if(!confirm(translateText("@"+userId+" のアカウントを完全に削除します。連絡先・個別チャット・暗号化メッセージも削除されます。この操作は取り消せません。続行しますか？")))return;
  const password=prompt(translateText("本人確認のため、現在のパスワードを入力してください。"));
  if(password===null)return;
  el.deleteAccount.disabled=true;
  try {
    await api("/api/auth/delete",{method:"POST",body:{password}});
    await removeIdentity(userId);
    await closeCryptoV2Session();
    
    cryptoV2Module=null;cryptoV2Ready=false;currentUser=null;identityPrivateKey=null;identityPublicKey=null;identitySigningPublicKey=null;activeConversation=null;activeKey=null;activeProtocolVersion=1;
    clearInterval(authTimer);clearInterval(refreshTimer);
    setAuthMode("login");showAuth();toast("アカウントと関連データを削除しました。");
  } catch(e) {showError(e);}
  finally {el.deleteAccount.disabled=false;}
}
async function logout() {
  el.logout.disabled=true;
  try {
    try {
      const registration=await navigator.serviceWorker?.getRegistration("/");
      const subscription=await registration?.pushManager?.getSubscription();
      if(subscription) {
        await api("/api/push/subscriptions",{method:"DELETE",body:{endpoint:subscription.endpoint}});
        await subscription.unsubscribe();
      }
    } catch { /* Logout must remain possible if push cleanup is unavailable. */ }
    voiceCall?.stop();stopVerifySocket();
    await api("/api/auth/logout",{method:"POST"});
    await closeCryptoV2Session();
    
    currentUser=null;identityPrivateKey=null;identityPublicKey=null;identitySigningPublicKey=null;activeConversation=null;activeKey=null;
    clearInterval(authTimer);clearInterval(refreshTimer);setAuthMode("login");showAuth();toast("ログアウトしました。");
  } catch(e) {showError(e);}
  finally {el.logout.disabled=false;}
}
function userAction(userId,label,fn) {
  const row=document.createElement("div");row.className="user-result";
  const name=document.createElement("span");name.textContent=userId;
  const button=document.createElement("button");button.type="button";button.textContent=label;button.addEventListener("click",fn);
  row.append(name,button);return row;
}
async function searchUsers() {
  const q=el.search.value.trim().toLowerCase();el.results.replaceChildren();
  if(!/^[a-z0-9_]{1,32}$/.test(q)){el.results.textContent=formatError(appError("USER_SEARCH_QUERY_INVALID","1文字以上のユーザーIDを入力してください。"));return;}
  try {
    const data=await api("/api/users/search?q="+encodeURIComponent(q));
    if(!data.users.length){el.results.textContent="ユーザーが見つかりませんでした。";return;}
    for(const user of data.users)el.results.append(userAction(user.userId,"連絡先招待を送信",async()=>{
      try {
        await api("/api/contact-invitations",{method:"POST",body:{userId:user.userId}});
        el.results.replaceChildren();
        const row=document.createElement("div");row.className="user-result";
        const label=document.createElement("span");label.textContent="@"+user.userId+" へ連絡先招待を送信しました。相手の承認を待っています。";
        row.append(label);el.results.append(row);
        toast("招待を送信しました。相手が承認すると暗号鍵交換が自動で始まります。");
        await refreshSidebar();
      } catch(e){showError(e);}
    }));
  } catch(e){el.results.textContent=formatError(e);}
}
async function pollContactInvitations() {
  if(!currentUser || !navigator.onLine) return;
  const data = await api("/api/contact-invitations");
  const outgoing = new Set((data.invitations||[])
    .filter(i=>i.inviter_user_id===currentUser.userId).map(i=>i.invitee_user_id));
  if(knownOutgoingInvitees) {
    const accepted = [...knownOutgoingInvitees].filter(userId=>!outgoing.has(userId));
    if(accepted.length) {
      await refreshSidebar();
      for(const userId of accepted) {
        // Only prompt when the invitee actually became a contact (accept),
        // not when an invitation expired or was withdrawn. The prompt only
        // opens the dialog; trust still requires manual SAS/QR confirmation.
        if(knownContacts.some(c=>c.userId===userId) && !verifyPromptShownFor.has(userId)) {
          verifyPromptShownFor.add(userId);
          toast("@" + userId + " " + t("verify.invitationAccepted"), 8000);
          showSasVerification(userId).catch(error=>showError(error));
        }
      }
      return;
    }
  }
  knownOutgoingInvitees = outgoing;
}
function renderInvitations(invitations) {
  el.invitations.replaceChildren();
  const incoming=invitations.filter(i=>i.invitee_user_id===currentUser.userId);
  const outgoing=invitations.filter(i=>i.inviter_user_id===currentUser.userId);
  knownOutgoingInvitees = new Set(outgoing.map(i=>i.invitee_user_id));
  for(const inv of incoming) {
    const card=document.createElement("article");card.className="invitation-card";
    const title=document.createElement("strong");title.textContent="@"+inv.inviter_user_id+" から連絡先招待";
    const note=document.createElement("p");note.textContent="相手のアカウントから招待されています。承認すると相互連絡先になり、暗号化鍵交換が開始されます。";
    const approve=document.createElement("button");approve.type="button";approve.className="invitation-action";approve.textContent="連絡先として承認";
    approve.addEventListener("click",async()=>{
      approve.disabled=true;
      try {
        await api("/api/contact-invitations/"+inv.id+"/accept",{method:"POST",body:{}});
        toast("連絡先を承認しました。本人確認（SAS照合）をしてください。");
        await refreshSidebar();
        showSasVerification(inv.inviter_user_id).catch(error=>showError(error));
        runAutomaticCryptoMaintenance({force:true}).catch(error=>console.warn("SecureChat contact key exchange retry failed:",error?.code||"CRYPTO_AUTO_EXCHANGE_ERROR"));
      } catch(error) { showError(error);approve.disabled=false; }
    });
    card.append(title,note,approve);el.invitations.append(card);
  }
  for(const inv of outgoing) {
    const card=document.createElement("article");card.className="invitation-card";
    const title=document.createElement("strong");title.textContent="@"+inv.invitee_user_id+" への招待";
    const note=document.createElement("p");note.textContent="相手の承認待ちです。承認されると連絡先登録と暗号鍵交換が自動で始まります。";
    card.append(title,note);el.invitations.append(card);
  }
  if(!incoming.length&&!outgoing.length) {
    const empty=document.createElement("p");empty.className="sidebar-empty";empty.textContent="進行中の招待はありません。";el.invitations.append(empty);
  }
}
function setSidebarScreen(screen) {
  activeSidebarScreen = screen === "contacts" ? "contacts" : "messages";
  const contacts = activeSidebarScreen === "contacts";
  el.contactsScreen.hidden = !contacts;
  el.messagesScreen.hidden = contacts;
  el.contactsTab.setAttribute("aria-pressed", String(contacts));
  el.messagesTab.setAttribute("aria-pressed", String(!contacts));
}
function showContactProfile(userId, locale = null, avatarKey = "blue") {
  activeProfileUserId = String(userId);
  const label = "@" + activeProfileUserId;
  el.contactProfileTitle.textContent = label;
  el.contactProfileId.textContent = "ユーザーID: " + label;
  renderAvatar(el.contactProfileAvatar, avatarKey, activeProfileUserId.slice(0,1).toUpperCase());
  if (el.contactProfileLocale) el.contactProfileLocale.textContent = t("profile.locale") + ": " + (locale || t("profile.localeUnknown"));
  el.contactProfileView.hidden = false;
  document.body.classList.add("contact-profile-active");
  setMobileView("chat");
}
function closeContactProfile() {
  el.contactProfileView.hidden = true;
  document.body.classList.remove("contact-profile-active");
  activeProfileUserId = null;
  setSidebarScreen("contacts");
  setMobileView("list");
}
async function refreshSidebar() {
  const data=await Promise.all([api("/api/contacts"),api("/api/conversations"),api("/api/contact-invitations")]);
  const contacts=data[0].contacts||[],conversations=data[1].conversations||[];
  knownContacts=contacts;
  renderInvitations(data[2].invitations||[]);
  const ownRecordForVerify = await storedIdentity(currentUser.userId).catch(()=>null);
  const verifiedPins = ownRecordForVerify?.verifiedPeerPins || {};
  const contactVerified = new Map(await Promise.all(contacts.map(async c=>{
    const peer = await api("/api/keys/"+encodeURIComponent(c.userId)).catch(()=>null);
    return [c.userId, Boolean(peer && verifiedPins[c.userId]===peer.identitySigningPublicKey)];
  })));
  el.contactCount.textContent=String(contacts.length);el.conversationCount.textContent=String(conversations.length);
  const unreadRequestId=++unreadRefreshRequestId;

  el.contacts.replaceChildren();el.conversations.replaceChildren();
  if(!contacts.length){const p=document.createElement("p");p.className="sidebar-empty";p.textContent="連絡先はまだありません。";el.contacts.append(p);}
  for(const c of contacts){
    const row=document.createElement("div");row.className="contact-row";
    const open=document.createElement("button");open.type="button";open.className="sidebar-user-button";
    const contactAvatar=document.createElement("span");contactAvatar.className="contact-avatar";
    renderAvatar(contactAvatar,c.avatarKey,Array.from(c.userId)[0]||"U");
    const contactName=document.createElement("span");contactName.className="contact-name";contactName.textContent=c.userId;
    open.append(contactAvatar,contactName);
    open.addEventListener("click",()=>showContactProfile(c.userId,c.locale,c.avatarKey));
    const remove=document.createElement("button");remove.type="button";remove.className="contact-remove";remove.textContent="削除";
    remove.title="@"+c.userId+"を連絡先から削除";
    remove.setAttribute("aria-label",c.userId+"を連絡先から削除");
    remove.addEventListener("click",async()=>{
      if(!confirm(translateText("@"+c.userId+"を連絡先から削除しますか？この相手との個別チャットと保存中のメッセージも削除されます。")))return;
      remove.disabled=true;
      try {
        await api("/api/contacts/"+encodeURIComponent(c.userId),{method:"DELETE"});
        if(activeConversation?.peerUserId===c.userId){
          activeConversation=null;activeKey=null;lastMessageCreatedAt=0;lastMessageId="";
          el.chatTitle.textContent="個別チャットを選択";
          el.chatSubtitle.textContent="連絡先を選択してください";
          el.fingerprint.hidden=true;
          welcome("連絡先を削除しました","別のユーザーを選択してチャットを始められます。");
          updateSend();
        }
        await refreshSidebar();
        toast("@"+c.userId+"を削除しました。");
      } catch(error) {showError(error);remove.disabled=false;}
    });
    const verifiedBadge=document.createElement("span");
    const isVerified=contactVerified.get(c.userId)===true;
    verifiedBadge.className="verify-badge"+(isVerified?" verified":" unverified");
    verifiedBadge.textContent=t(isVerified?"verify.verifiedBadge":"verify.unverifiedBadge");
    row.append(open,verifiedBadge);
    if(!isVerified){
      const verify=document.createElement("button");verify.type="button";verify.className="contact-verify";
      verify.textContent="SAS/QRで照合";
      verify.addEventListener("click",()=>showSasVerification(c.userId).catch(error=>showError(error)));
      row.append(verify);
    }
    row.append(remove);el.contacts.append(row);
  }
  if(!conversations.length){const p=document.createElement("p");p.className="sidebar-empty";p.textContent="チャットはまだありません。";el.conversations.append(p);}
  for(const c of conversations){
    if(c.kind==="group" && c.my_state==="invited"){
      const card=document.createElement("article");card.className="invitation-card";
      const title=document.createElement("strong");
      title.textContent="グループ招待: "+groupTitle(c);
      const note=document.createElement("p");
      note.textContent="承認するまで鍵は配布されず、メッセージも読めません。グループ名とメンバー構成はサーバーに見えます。";
      const accept=document.createElement("button");accept.type="button";
      accept.className="invitation-action";accept.textContent="グループに参加";
      accept.addEventListener("click",async()=>{
        accept.disabled=true;
        try {
          await api("/api/conversations/"+c.id+"/accept",{method:"POST",body:{}});
          await refreshSidebar();
          await selectConversation({...c,my_state:"active"});
          runAutomaticCryptoMaintenance({force:true}).catch(()=>{});
        } catch(error){showError(error);accept.disabled=false;}
      });
      const decline=document.createElement("button");decline.type="button";
      decline.className="invitation-action";decline.textContent="辞退";
      decline.addEventListener("click",async()=>{
        decline.disabled=true;
        try {
          await api("/api/conversations/"+c.id+"/decline",{method:"POST",body:{}});
          await refreshSidebar();
        } catch(error){showError(error);decline.disabled=false;}
      });
      card.append(title,note,accept,decline);el.conversations.append(card);
      continue;
    }
    const b=document.createElement("button");b.type="button";b.className="sidebar-user-button";
    b.dataset.conversationId=String(c.id);
    const label=document.createElement("span");
    label.textContent=c.kind==="group" ? "👥 "+groupTitle(c) : c.peer_user_id;
    const badge=document.createElement("span");badge.className="unread-badge";
    const unread=Number(c.unread_count||0);
    badge.textContent=unread>99?"99+":String(unread);
    badge.hidden=unread===0;
    b.append(label,badge);
    b.classList.toggle("active",activeConversation?.id===c.id);
    b.addEventListener("click",()=>selectConversation(c));
    el.conversations.append(b);
  }
  if(unreadRequestId===unreadRefreshRequestId)applyUnreadCounts(conversations);
}
async function openConversation(peerUserId, triggerButton = null) {
  const peerKey=String(peerUserId).toLowerCase();
  if(openingConversationPeers.has(peerKey))return;
  openingConversationPeers.add(peerKey);
  if(triggerButton)triggerButton.disabled=true;
  try {
    const result=await api("/api/conversations",{method:"POST",body:{recipientUserId:peerUserId}});
    await refreshSidebar();
    await selectConversation({id:result.conversationId,peer_user_id:peerUserId});
  } catch(e){showError(e);}
  finally {
    openingConversationPeers.delete(peerKey);
    if(triggerButton)triggerButton.disabled=false;
  }
}
async function selectConversation(c) {
  if (!navigator.onLine) {
    toast("オフライン中は現在表示中の会話を保持します。接続が戻ると切り替えられます。", 5000);
    return;
  }
  setMobileView("chat");
  if(c.kind==="group") { await selectGroupConversation(c); return; }
  activeGroupMembers=[];activeGroupUnverified=[];
  if(el.groupPanel)el.groupPanel.hidden=true;
  activeConversation={id:c.id,peerUserId:c.peer_user_id,kind:"direct"};
  el.conversations.querySelectorAll("[data-conversation-id]").forEach(button => {
    button.classList.toggle("active", button.dataset.conversationId === String(c.id));
  });
  activeKey=null;
  activeProtocolVersion=1;
  activePeerSigningKey=null;
  activePeerIdentityTrusted=false;
  activeCryptoMode={protocolVersion:1,approvedByMe:false,approvedByPeer:false};
  el.fingerprint.hidden=true;
  lastMessageCreatedAt=0;lastMessageId="";messageLoadBusy=false;cryptoMessagesNeedRetry=false;
  el.chatTitle.textContent=c.peer_user_id;
  voiceCall?.refresh();
  el.chatSubtitle.textContent="@"+c.peer_user_id+" · 1対1の個別チャット";
  el.securityTitle.textContent="暗号化チャット";
  el.securityDescription.textContent="この会話の暗号化方式を確認しています。旧v1の履歴は復号互換を維持し、v2への移行が完了するまで新規送信を制限します。";
  el.securityTag.textContent="E2EE";
  el.composerHint.textContent="暗号化 · メッセージは1時間後に削除";
  welcome("暗号化チャット","このブラウザーで暗号化してから送信します。");
  updateSend();
  try {
    await deriveKey(c.id,c.peer_user_id);
    // A conversation created after sign-in was not present in the initial
    // maintenance pass. Run device sync and the mutual-contact key exchange
    // now, before the composer can attempt a legacy send.
    if(cryptoV2Required && cryptoV2Ready) {
      await runAutomaticCryptoMaintenance();
    }
    await refreshCryptoConversationMode();
    await maybeAutoApproveCryptoV2ForActiveConversation();
    if(activeProtocolVersion===2) {
      el.securityTitle.textContent="前方秘匿性v2 — 端末別暗号化";
      el.securityDescription.textContent="Olmで端末間の鍵を配布し、Megolmのメッセージ鍵ラチェットで暗号化します。未確認端末には鍵を共有しません。";
      el.securityTag.textContent="RATCHET v2";
    } else {
      el.securityTitle.textContent="旧方式 v1 — 一時的に送受信を有効化";
      el.securityDescription.textContent=cryptoV2Required
        ? "v1は会話単位の長期鍵を使用し、前方秘匿性はありません。v2への移行が完了するまで新規送信はできません。"
        : "一時的な互換モードです。新規メッセージは会話単位のAES-GCM鍵で暗号化します。前方秘匿性はありません。既存v2メッセージは保存されていますが、このモードでは復号できません。";
      el.securityTag.textContent=cryptoV2Required?"旧方式 / 送信停止":"一時互換モード v1";
    }
    await loadMessages(true);
    
    updateSend();
  } catch(e) {
    showError(e,"暗号鍵を準備できません: ");
    el.input.disabled=true;
  }
  updateCryptoV2Controls();
}
async function selectGroupConversation(c) {
  activeConversation={id:c.id,kind:"group",title:c.title||null,
    member_count:c.member_count,myRole:c.my_role,myState:c.my_state,peerUserId:null};
  el.conversations.querySelectorAll("[data-conversation-id]").forEach(button => {
    button.classList.toggle("active", button.dataset.conversationId === String(c.id));
  });
  activeKey=null;activeProtocolVersion=2;
  activePeerSigningKey=null;activePeerIdentityTrusted=false;
  activeCryptoMode={protocolVersion:2,approvedByMe:true,approvedByPeer:true,kind:"group"};
  el.fingerprint.hidden=true;
  lastMessageCreatedAt=0;lastMessageId="";messageLoadBusy=false;cryptoMessagesNeedRetry=false;
  el.chatTitle.textContent=groupTitle(c);
  el.chatSubtitle.textContent="グループ · 前方秘匿性v2専用";
  voiceCall?.refresh();
  el.securityTitle.textContent="前方秘匿性v2 — グループ";
  el.securityDescription.textContent="Olmで端末間の鍵を配布し、Megolm鍵は1メッセージごとに更新します。未照合メンバーがいる間は送信できません。グループ名とメンバー構成はサーバーに見えます。";
  el.securityTag.textContent="GROUP v2";
  el.composerHint.textContent="暗号化 · メッセージは1時間後に削除";
  welcome("グループチャット","招待を承認したメンバーだけが読めます。");
  updateSend();
  try {
    await refreshActiveGroupMembers();
    el.chatTitle.textContent=groupTitle(activeConversation);
    el.chatSubtitle.textContent="グループ · "+activeGroupMembers.filter(m=>m.state==="active").length+"人参加中";
    renderGroupPanel();
    if(cryptoV2Ready && cryptoV2Module) {
      await runAutomaticCryptoMaintenance({force:true}).catch(()=>{});
      await refreshCryptoConversationMode();
    } else {
      cryptoV2StatusMessage="この端末のv2暗号鍵を準備できていないため、グループの送受信はできません。1対1のv1チャットはそのまま使えます。";
      updateCryptoV2Controls();
    }
    await loadMessages(true);
    updateSend();
  } catch(e) {
    showError(e,"グループを準備できません: ");
    el.input.disabled=true;
  }
  updateCryptoV2Controls();
}
async function loadMessages(fullSync=false) {
  if(!navigator.onLine || !activeConversation || messageLoadBusy)return;
  messageLoadBusy=true;
  const id=activeConversation.id,peer=activeConversation.peerUserId;
  const isGroup=activeConversation.kind==="group";
  const shouldFullSync = fullSync || cryptoMessagesNeedRetry;
  let retryV2Messages = false;
  try {
    const key=isGroup ? null : await deriveKey(id,peer);
    const senderLabels=new Map(activeGroupMembers.map(member=>[member.internalId,member.userId]));
    const cursor=shouldFullSync||!lastMessageCreatedAt?"":("?after="+lastMessageCreatedAt+"&afterId="+encodeURIComponent(lastMessageId));
    const data=await api("/api/conversations/"+id+"/messages"+cursor);
    if(!activeConversation||activeConversation.id!==id)return;
    // A sender uploads the Olm-encrypted room key before storing the Megolm
    // message. Sync again after fetching any V2 batch so a message arriving
    // just after the periodic inbox sync cannot be consumed before its key.
    const hasV2Messages = data.messages.some(message => Number(message.protocol_version||1)===2);
    if(activeProtocolVersion===2 && cryptoV2Ready &&
       (fullSync || hasV2Messages || Date.now()-lastCryptoInboxSyncAt >= CRYPTO_INBOX_SYNC_INTERVAL_MS)) {
      await cryptoV2Module.syncCryptoV2(currentUser.userId);
      lastCryptoInboxSyncAt = Date.now();
    }
    if(hasV2Messages && (!cryptoV2Ready || !cryptoV2Module) && (cryptoV2Required || isGroup)) {
      // While V2 is enabled, preserve the cursor so messages can be retried
      // after device initialization. In the explicit legacy rollback mode,
      // continue rendering V1 messages and leave V2 ciphertext untouched.
      if(Date.now()-lastCryptoV2ReadinessErrorAt >= CRYPTO_INBOX_SYNC_INTERVAL_MS) {
        lastCryptoV2ReadinessErrorAt = Date.now();
        const error = cryptoV2InitializationError?.code
          ? cryptoV2InitializationError
          : appError("CRYPTO_V2_DEVICE_NOT_INITIALIZED","この端末のv2暗号鍵を初期化できていません。端末の鍵を削除せず、設定画面で状態を確認してください。");
        showError(error,"v2メッセージの復号を開始できません: ");
      }
      return;
    }
    if(shouldFullSync) {
      el.list.replaceChildren();
      lastMessageCreatedAt=0;lastMessageId="";
    }
    for(const m of data.messages) {
      try {
        const senderLabel=isGroup ? (senderLabels.get(m.sender_user_id)||"不明なメンバー") : peer;
        const plain=Number(m.protocol_version||1)===2
          ? (cryptoV2Module
              ? await cryptoV2Module.decryptConversationMessage(currentUser.userId,id,senderLabel,m)
              : "V2暗号文（現在の一時互換モードでは復号できません。暗号文は保持されています）。")
          : await decryptText(m,key);
        appendMessage(plain,m.sender_user_id,m.created_at,m.expires_at,m.id,isGroup?senderLabel:null);
      } catch(error) {
        // A ciphertext already claimed by a different server message ID is a
        // replay. Do not render a fake decryption-error bubble or retry it forever.
        if(error?.code !== "CRYPTO_MESSAGE_REPLAY") {
          appendMessage(
            Number(m.protocol_version||1)===2
              ? "復号できません（この端末の鍵・送信端末の本人確認・受信済み鍵を確認してください）。"
              : "復号できません（鍵が一致しない可能性があります）。",
            m.sender_user_id,m.created_at,m.expires_at,m.id,
            isGroup?(senderLabels.get(m.sender_user_id)||"不明なメンバー"):null
          );
          if(Number(m.protocol_version||1)===2 && (cryptoV2Required || isGroup)) {
            retryV2Messages = true;
            showError(error,"v2メッセージの検証に失敗しました: ");
          }
        }
      }
      if(m.created_at>lastMessageCreatedAt || (m.created_at===lastMessageCreatedAt && m.id>lastMessageId)) {
        lastMessageCreatedAt=m.created_at;lastMessageId=m.id;
      }
    }
    // A failed V2 decrypt may only mean its Olm room-key event has not arrived yet.
    // Re-fetch the conversation and sync the crypto inbox on the next poll instead
    // of advancing past the ciphertext permanently.
    cryptoMessagesNeedRetry = retryV2Messages;
    const now=Date.now();
    el.list.querySelectorAll(".message-row").forEach(row=>{
      if(Number(row.dataset.expiresAt)<=now)row.remove();
    });
    if(!el.list.querySelector(".message-row"))welcome("最初のメッセージを送ろう","メッセージは送信から1時間で削除されます。");
    else if(data.messages.length)el.list.scrollTop=el.list.scrollHeight;
  } finally {
    messageLoadBusy=false;
  }
}
async function sendMessage() {
  if(busy||!activeConversation)return;
  if(!navigator.onLine) {
    toast("オフライン中です。下書きはこの画面に残ります。接続が戻ってから送信してください。", 5000);
    return;
  }
  const text=el.input.value.trim();if(!text)return;
  if(Array.from(text).length>MAX_MESSAGE_LENGTH){showError(appError("MESSAGE_LENGTH_EXCEEDED","メッセージは2000文字以内にしてください。"));return;}
  busy=true;updateSend();
  try {
    if(activeConversation.kind==="group") {
      // Groups are v2-only in every rollout mode; never fall back to v1.
      if(!cryptoV2Ready || !cryptoV2Module) {
        throw appError(cryptoV2InitializationError?.code || "CRYPTO_V2_DEVICE_NOT_INITIALIZED",
          "この端末のv2暗号鍵を初期化できていません。グループ送信はできません（1対1のv1チャットは使えます）。");
      }
      await refreshActiveGroupMembers();
      renderGroupPanel();
      if(activeGroupUnverified.length) {
        throw appError("GROUP_MEMBER_UNVERIFIED",
          "未照合メンバーがいるため送信を保留しています: "+
          activeGroupUnverified.map(u=>"@"+u).join("、")+"（SAS/QR照合が必要です）");
      }
      await cryptoV2Module.encryptConversationMessage(
        currentUser.userId,activeConversation.id,activeGroupParticipantIds(),text
      );
    } else if(cryptoV2Required) {
      if(!cryptoV2Ready || !cryptoV2Module) {
        const initializationError=cryptoV2InitializationError;
        throw appError(
          initializationError?.code || "CRYPTO_V2_DEVICE_NOT_INITIALIZED",
          initializationError?.message || "この端末のv2暗号鍵を初期化できていません。再読み込み後も続く場合は端末登録状態を確認してください。"
        );
      }

      // Re-read the authoritative conversation mode before every send. This
      // also covers conversations upgraded by the peer in another session.
      await refreshCryptoConversationMode();
      if(activeProtocolVersion!==2) {
        await runAutomaticCryptoMaintenance();
        await refreshCryptoConversationMode();
        await maybeAutoApproveCryptoV2ForActiveConversation();
        await refreshCryptoConversationMode();
      }
      if(activeProtocolVersion!==2) {
        const message = activeCryptoMode.approvedByMe && !activeCryptoMode.approvedByPeer
          ? "この端末のv2準備は完了しています。相手側でSecureChatを開き、端末登録と連絡先の本人確認を完了してください。"
          : activeCryptoMode.approvedByPeer
            ? "相手側の準備は完了しています。この端末の端末登録と連絡先の本人確認を完了してください。"
            : "v2移行には双方の端末登録と、承認済み連絡先の署名鍵確認が必要です。鍵変更の警告がある場合は別経路で指紋を照合してください。";
        cryptoV2StatusMessage=message;
        updateCryptoV2Controls();
        throw appError("CRYPTO_V2_NOT_READY",message);
      }

      await cryptoV2Module.encryptConversationMessage(
        currentUser.userId,activeConversation.id,activeConversation.peerUserId,text
      );
    } else {
      const key=await deriveKey(activeConversation.id,activeConversation.peerUserId);
      const encrypted=await encryptText(text,key);
      await api("/api/conversations/"+activeConversation.id+"/messages",{method:"POST",body:encrypted});
    }
    el.input.value="";el.input.style.height="auto";await loadMessages(true);
  } catch(e){showError(e);}
  finally {busy=false;updateSend();el.input.focus();}
}
setMobileView("list");
el.mobileBack.addEventListener("click",()=>setMobileView("list"));
window.addEventListener("resize",()=>setMobileView(mobileView));
el.loginTab.addEventListener("click",()=>setAuthMode("login"));
el.registerTab.addEventListener("click",()=>setAuthMode("register"));
el.form.addEventListener("submit",submitAuth);
el.passwordChangeForm.addEventListener("submit",submitAdminPasswordChange);
el.logout.addEventListener("click",logout);
el.notificationButton?.addEventListener("click",enableBrowserNotifications);
updateNotificationButton();
async function loadOauthConnections() {
  const panel=document.querySelector("#oauth-connections-panel");
  if(!panel)return;
  panel.hidden=false; panel.textContent="読み込み中…";
  try {
    const data=await api("/api/oauth/connections");
    panel.textContent="";
    if(!(data.connections||[]).length) { panel.textContent="連携中のサービスはありません。"; return; }
    for(const conn of data.connections) {
      const row=document.createElement("div");
      const label=document.createElement("span");
      label.textContent=conn.name+" ("+conn.scope+")";
      const button=document.createElement("button");
      button.type="button"; button.textContent="解除";
      button.addEventListener("click",async()=>{
        button.disabled=true;
        try { await api("/api/oauth/connections/"+encodeURIComponent(conn.clientId),{method:"DELETE"}); await loadOauthConnections(); }
        catch(error) { button.disabled=false; showError(error,"連携解除に失敗しました: "); }
      });
      row.append(label,button); panel.append(row);
    }
  } catch { panel.textContent="連携情報を取得できませんでした。"; }
}
document.querySelector("#oauth-connections-button")?.addEventListener("click",loadOauthConnections);
el.deleteAccount.addEventListener("click",deleteAccount);
el.registrationInviteButton.addEventListener("click",issueRegistrationInvite);
el.searchButton.addEventListener("click",searchUsers);
el.messagesTab.addEventListener("click",()=>setSidebarScreen("messages"));
el.contactsTab.addEventListener("click",()=>setSidebarScreen("contacts"));
el.profileBack.addEventListener("click",closeContactProfile);
el.contactProfileMessage.addEventListener("click",()=>{
  const peer = activeProfileUserId;
  if(!peer)return;
  el.contactProfileView.hidden = true;
  document.body.classList.remove("contact-profile-active");
  activeProfileUserId = null;
  setSidebarScreen("messages");
  openConversation(peer);
});
el.search.addEventListener("keydown",e=>{if(e.key==="Enter")searchUsers();});
el.input.addEventListener("input",()=>{el.input.style.height="auto";el.input.style.height=Math.min(el.input.scrollHeight,125)+"px";updateSend();});
el.input.addEventListener("keydown",e=>{if(e.key==="Enter"&&!e.shiftKey&&!e.isComposing){e.preventDefault();sendMessage();}});
el.send.addEventListener("click",sendMessage);
el.identityRetryButton?.addEventListener("click",retryIdentitySetup);
el.groupCreateButton?.addEventListener("click",()=>{
  const panel=el.groupCreatePanel;
  if(!panel)return;
  panel.hidden=!panel.hidden;
  if(panel.hidden)return;
  el.groupMemberChoices.replaceChildren();
  if(!knownContacts.length){
    const empty=document.createElement("p");empty.className="sidebar-empty";
    empty.textContent="連絡先がまだありません。先に連絡先を追加してください。";
    el.groupMemberChoices.append(empty);
  }
  for(const contact of knownContacts){
    const label=document.createElement("label");label.className="group-member-choice";
    const checkbox=document.createElement("input");
    checkbox.type="checkbox";checkbox.value=contact.userId;
    const name=document.createElement("span");name.textContent="@"+contact.userId;
    label.append(checkbox,name);el.groupMemberChoices.append(label);
  }
});
el.groupCreateSubmit?.addEventListener("click",async()=>{
  const memberUserIds=[...el.groupMemberChoices.querySelectorAll("input:checked")]
    .map(input=>input.value);
  if(memberUserIds.length<2){toast("グループには連絡先を2人以上選んでください。");return;}
  if(memberUserIds.length>9){toast("グループは最大10人までです。");return;}
  el.groupCreateSubmit.disabled=true;
  try {
    const result=await api("/api/conversations/group",{method:"POST",body:{
      title:el.groupTitleInput.value.trim()||null,
      memberUserIds,
      clientRequestId:crypto.randomUUID()
    }});
    const createdTitle=el.groupTitleInput.value.trim()||null;
    el.groupCreatePanel.hidden=true;
    el.groupTitleInput.value="";
    toast("グループを作成しました。招待したメンバーの承認を待っています。");
    await refreshSidebar();
    await selectConversation({id:result.conversationId,kind:"group",
      title:createdTitle,my_state:"active",my_role:"owner"});
  } catch(error){showError(error);}
  finally{el.groupCreateSubmit.disabled=false;}
});
window.addEventListener("focus",()=>{
  if(!currentUser)return;
  refreshUnreadCounts().catch(()=>{});
  retryCryptoDeviceInitialization().catch(error=>console.warn("SecureChat device registration retry failed:",error?.code||"CRYPTO_INIT_ERROR"));
  if(activeConversation && navigator.onLine)loadMessages(false).catch(()=>{});
});
document.addEventListener("visibilitychange",()=>{
  if(!currentUser)return;
  if(document.visibilityState==="visible" && document.hasFocus())refreshUnreadCounts().catch(()=>{});
  if(document.visibilityState==="visible" && document.hasFocus() && activeConversation && navigator.onLine)loadMessages(false).catch(()=>{});
});

// 1:1 voice calls (flag-gated server-side; UI stays hidden while disabled).
const voiceCall = initVoiceCall({
  api,
  toast,
  getCurrentUser: () => currentUser,
  getActivePeerUserId: () =>
    activeConversation?.kind === "direct" ? activeConversation.peerUserId : null,
  verifiedPeerSigningKey: async (peerUserId) => {
    const peer = await verifiedAccountRoot(peerUserId);
    return peer.identitySigningPublicKey;
  },
  ownSigningKey: async () => {
    if (!currentUser) return null;
    const record = await storedIdentity(currentUser.userId);
    if (!record?.signingPrivateKey || !record?.signingPublicKey) return null;
    return { privateKey: record.signingPrivateKey, publicKey: record.signingPublicKey };
  }
});

async function bootstrap() {
  setAuthMode("login");state("connecting","認証確認中");
  try {
    const session=await checkSession();
    if(!session.authenticated||!session.user){
      el.authLoading.hidden=true;
      showAuth();
      return;
    }
    await signIn(session.user);
    el.authLoading.hidden=true;
  } catch(e){
    el.authLoading.hidden=true;
    showAuth(formatError(e,"初期化できませんでした: "));
  }
}
bootstrap();

document.addEventListener("securechat:localechange", () => {
  originalDocumentTitle=t("title.chat");
  const unread=Number(el.unreadTotal.textContent.match(/\d+/)?.[0]||0);
  document.title=unread?"("+unread+") "+originalDocumentTitle:originalDocumentTitle;
  setAuthMode(authMode);
  updateNotificationButton();
  updateCryptoV2Controls();
});


document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && currentUser) {
    runAutomaticCryptoMaintenance().catch(() => {});
  }
});
window.addEventListener("focus", () => {
  if (currentUser) runAutomaticCryptoMaintenance().catch(() => {});
});
window.addEventListener("offline", () => {
  state("offline", "オフライン・ローカル表示");
});
window.addEventListener("online", async () => {
  if (!currentUser) return;
  const connected = await refreshConnectionStatus();
  if (!connected) return;
  refreshSidebar().catch(() => {});
  try { await retryCryptoDeviceInitialization(); } catch(error) {
    console.warn("SecureChat device registration retry failed:",error?.code||"CRYPTO_INIT_ERROR");
  }
  if (activeConversation) loadMessages(true).catch(() => {});
  runAutomaticCryptoMaintenance().catch(() => {});
});
