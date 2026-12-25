// SecureChat 1:1 voice calls (MVP client).
//
// Encryption premise: audio is peer-to-peer DTLS-SRTP. Every SDP and ICE
// candidate is signed with the account signing key and verified against the
// SAS/QR-verified pin (verifiedPeerPins) before use, and calls are only
// possible with verified peers in both directions. The server/TURN relay
// only ever see SRTP ciphertext; no call history is stored anywhere.
import { t } from "./i18n.js?v=20261225-verify1";

const RELAY_ONLY_KEY = "securechat-voice-relay-only";
const RING_TIMEOUT_MS = 45 * 1000;
const ICE_GATHER_TIMEOUT_MS = 2500;

const encoder = new TextEncoder();

function toB64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function fromB64(s) {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

async function sha256B64(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return toB64(new Uint8Array(digest));
}

// Canonical messages that are signed. Exported for tests.
export async function voiceSdpMessage(callId, from, to, kind, sdp) {
  return encoder.encode(
    "SecureChat voice-call:v1\n" + callId + "\n" + from + "\n" + to + "\n" +
    kind + "\n" + await sha256B64(sdp)
  );
}
export async function voiceIceMessage(callId, from, to, candidate) {
  return encoder.encode(
    "SecureChat voice-ice:v1\n" + callId + "\n" + from + "\n" + to + "\n" +
    await sha256B64(candidate)
  );
}

export function formatCallDuration(ms) {
  const total = Math.max(0, Math.floor(ms / 1000));
  const minutes = Math.floor(total / 60);
  const seconds = total % 60;
  return minutes + ":" + String(seconds).padStart(2, "0");
}

export function relayOnlyEnabled(storage = globalThis.localStorage) {
  try { return storage?.getItem(RELAY_ONLY_KEY) === "1"; } catch { return false; }
}

// ctx provided by app.js:
//   api(path, options)            - authenticated JSON API helper
//   toast(message)                - toast display
//   getCurrentUser()              - { userId } | null
//   getActivePeerUserId()         - direct-chat peer or null
//   verifiedPeerSigningKey(peer)  - Promise<base64 key>, throws if the peer
//                                   is not SAS/QR-verified on this device
//   ownSigningKey()               - Promise<{ privateKey, publicKey } | null>
export function initVoiceCall(ctx) {
  if (typeof document === "undefined") return null;

  const state = {
    enabled: false,
    socket: null,
    reconnectTimer: null,
    reconnectDelay: 1000,
    call: null, // { callId, peer, role, phase, pc, stream, startedAt, timer, muted, relay }
    pendingIce: []
  };

  // --- DOM (injected so index.html stays almost untouched) -----------------
  const callButton = document.createElement("button");
  callButton.type = "button";
  callButton.id = "voice-call-button";
  callButton.className = "voice-call-button";
  callButton.hidden = true;
  callButton.textContent = "📞";
  document.querySelector(".header-actions")?.prepend(callButton);

  const relayLabel = document.createElement("label");
  relayLabel.className = "voice-relay-toggle";
  relayLabel.hidden = true;
  const relayCheckbox = document.createElement("input");
  relayCheckbox.type = "checkbox";
  relayCheckbox.checked = relayOnlyEnabled();
  const relayText = document.createElement("span");
  relayLabel.append(relayCheckbox, relayText);
  document.querySelector("#notification-enable-button")?.after(relayLabel);
  relayCheckbox.addEventListener("change", () => {
    try {
      localStorage.setItem(RELAY_ONLY_KEY, relayCheckbox.checked ? "1" : "0");
    } catch { /* private mode */ }
  });

  const overlay = document.createElement("section");
  overlay.className = "voice-call-overlay";
  overlay.hidden = true;
  overlay.setAttribute("role", "dialog");
  overlay.setAttribute("aria-live", "polite");
  const overlayTitle = document.createElement("strong");
  const overlayStatus = document.createElement("p");
  const overlayActions = document.createElement("div");
  overlayActions.className = "voice-call-actions";
  const answerButton = document.createElement("button");
  answerButton.type = "button";
  answerButton.className = "voice-call-answer";
  const rejectButton = document.createElement("button");
  rejectButton.type = "button";
  rejectButton.className = "voice-call-reject";
  const muteButton = document.createElement("button");
  muteButton.type = "button";
  muteButton.className = "voice-call-mute";
  const endButton = document.createElement("button");
  endButton.type = "button";
  endButton.className = "voice-call-end";
  overlayActions.append(answerButton, muteButton, rejectButton, endButton);
  overlay.append(overlayTitle, overlayStatus, overlayActions);
  document.body.append(overlay);

  const remoteAudio = document.createElement("audio");
  remoteAudio.autoplay = true;
  remoteAudio.hidden = true;
  document.body.append(remoteAudio);

  function renderLabels() {
    callButton.title = t("voice.call");
    callButton.setAttribute("aria-label", t("voice.call"));
    relayText.textContent = t("voice.relayOnly");
    answerButton.textContent = t("voice.answer");
    rejectButton.textContent = t("voice.reject");
    endButton.textContent = t("voice.end");
    muteButton.textContent = state.call?.muted ? t("voice.unmute") : t("voice.mute");
  }
  document.addEventListener("securechat:localechange", renderLabels);
  renderLabels();

  function refreshCallButton() {
    const peer = ctx.getActivePeerUserId();
    callButton.hidden = !(state.enabled && peer && !state.call);
    relayLabel.hidden = !state.enabled;
  }

  function showOverlay(title, status, { answer = false, reject = false, mute = false, end = false } = {}) {
    overlayTitle.textContent = title;
    overlayStatus.textContent = status;
    answerButton.hidden = !answer;
    rejectButton.hidden = !reject;
    muteButton.hidden = !mute;
    endButton.hidden = !end;
    overlay.hidden = false;
    renderLabels();
  }
  function hideOverlay() {
    overlay.hidden = true;
  }

  // --- Signing helpers ------------------------------------------------------
  async function sign(message) {
    const own = await ctx.ownSigningKey();
    if (!own?.privateKey) throw new Error(t("voice.noSigningKey"));
    const signature = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" }, own.privateKey, message);
    return toB64(new Uint8Array(signature));
  }
  async function verify(peerSigningKeyB64, signatureB64, message) {
    try {
      const key = await crypto.subtle.importKey(
        "raw", fromB64(peerSigningKeyB64),
        { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      return await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" }, key, fromB64(signatureB64), message);
    } catch {
      return false;
    }
  }

  // --- Signaling socket -----------------------------------------------------
  function sendSignal(payload) {
    if (state.socket?.readyState === WebSocket.OPEN) {
      state.socket.send(JSON.stringify(payload));
      return true;
    }
    return false;
  }

  function connectSocket() {
    if (!state.enabled || state.socket) return;
    const protocol = location.protocol === "https:" ? "wss:" : "ws:";
    const socket = new WebSocket(protocol + "//" + location.host + "/api/voice/ws");
    state.socket = socket;
    socket.addEventListener("open", () => { state.reconnectDelay = 1000; });
    socket.addEventListener("message", (event) => {
      let payload;
      try { payload = JSON.parse(event.data); } catch { return; }
      handleSignal(payload).catch(() => {});
    });
    socket.addEventListener("close", () => {
      if (state.socket === socket) state.socket = null;
      if (state.enabled && ctx.getCurrentUser()) {
        clearTimeout(state.reconnectTimer);
        state.reconnectTimer = setTimeout(connectSocket, state.reconnectDelay);
        state.reconnectDelay = Math.min(state.reconnectDelay * 2, 30000);
      }
    });
  }

  function disconnectSocket() {
    clearTimeout(state.reconnectTimer);
    const socket = state.socket;
    state.socket = null;
    try { socket?.close(); } catch { /* already closed */ }
  }

  // --- Peer connection ------------------------------------------------------
  async function createPeerConnection(peer) {
    const config = await ctx.api("/api/voice/ice-servers", { method: "POST", body: {} });
    const relayOnly = relayCheckbox.checked;
    if (relayOnly && !config.turn) {
      throw new Error(t("voice.relayUnavailable"));
    }
    const pc = new RTCPeerConnection({
      iceServers: config.iceServers,
      iceTransportPolicy: relayOnly ? "relay" : "all"
    });
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true },
      video: false
    });
    for (const track of stream.getAudioTracks()) pc.addTrack(track, stream);
    pc.addEventListener("track", (event) => {
      remoteAudio.srcObject = event.streams[0] || new MediaStream([event.track]);
      remoteAudio.play().catch(() => {});
    });
    pc.addEventListener("icecandidate", async (event) => {
      const call = state.call;
      if (!event.candidate || !call || call.pc !== pc) return;
      const candidate = event.candidate.candidate;
      try {
        const signature = await sign(await voiceIceMessage(
          call.callId, ctx.getCurrentUser().userId, peer, candidate));
        sendSignal({
          type: "voice:ice",
          callId: call.callId,
          candidate,
          sdpMid: event.candidate.sdpMid || undefined,
          sdpMLineIndex: event.candidate.sdpMLineIndex ?? undefined,
          signature
        });
      } catch { /* candidate signing failure: drop the candidate */ }
    });
    pc.addEventListener("connectionstatechange", () => {
      const call = state.call;
      if (!call || call.pc !== pc) return;
      if (pc.connectionState === "connected") {
        call.phase = "active";
        call.startedAt = call.startedAt || Date.now();
        startDurationTimer();
        showOverlay(peer, t("voice.connected"), { mute: true, end: true });
        detectRelay(pc).then((relay) => {
          if (state.call === call) call.relay = relay;
        }).catch(() => {});
      } else if (pc.connectionState === "failed" || pc.connectionState === "closed") {
        if (call.phase === "active" || call.phase === "connecting") {
          endCall("voice.connectionFailed", { notify: true });
        }
      } else if (pc.connectionState === "disconnected") {
        showOverlay(peer, t("voice.reconnecting"), { mute: true, end: true });
      }
    });
    return { pc, stream };
  }

  async function detectRelay(pc) {
    const stats = await pc.getStats();
    let relay = false;
    stats.forEach((report) => {
      if (report.type === "candidate-pair" && report.state === "succeeded") {
        const local = stats.get(report.localCandidateId);
        if (local?.candidateType === "relay") relay = true;
      }
    });
    return relay;
  }

  function waitForIceGathering(pc) {
    if (pc.iceGatheringState === "complete") return Promise.resolve();
    return new Promise((resolve) => {
      const timer = setTimeout(resolve, ICE_GATHER_TIMEOUT_MS);
      pc.addEventListener("icegatheringstatechange", () => {
        if (pc.iceGatheringState === "complete") {
          clearTimeout(timer);
          resolve();
        }
      });
    });
  }

  function startDurationTimer() {
    const call = state.call;
    if (!call || call.timer) return;
    call.timer = setInterval(() => {
      if (state.call !== call || !call.startedAt) return;
      const relayNote = call.relay ? " · " + t("voice.viaRelay") : "";
      overlayStatus.textContent =
        t("voice.connected") + " " + formatCallDuration(Date.now() - call.startedAt) + relayNote;
    }, 1000);
  }

  function cleanupCall() {
    const call = state.call;
    state.call = null;
    state.pendingIce = [];
    if (call) {
      clearTimeout(call.ringTimer);
      clearInterval(call.timer);
      for (const track of call.stream?.getTracks() || []) track.stop();
      try { call.pc?.close(); } catch { /* already closed */ }
    }
    remoteAudio.srcObject = null;
    hideOverlay();
    refreshCallButton();
  }

  function endCall(messageKey, { notify = false, signalType = "voice:end" } = {}) {
    const call = state.call;
    if (call && notify) sendSignal({ type: signalType, callId: call.callId });
    cleanupCall();
    if (messageKey) ctx.toast(t(messageKey));
  }

  // --- Outgoing -------------------------------------------------------------
  async function startCall(peer) {
    if (state.call || !peer) return;
    let peerSigningKey;
    try {
      // Verified-pin gate: throws unless SAS/QR-verified on this device.
      peerSigningKey = await ctx.verifiedPeerSigningKey(peer);
    } catch {
      ctx.toast(t("voice.verifiedOnly"));
      return;
    }
    const callId = crypto.randomUUID().replaceAll("-", "");
    const call = {
      callId, peer, peerSigningKey, role: "caller", phase: "connecting",
      pc: null, stream: null, startedAt: null, timer: null, muted: false, relay: false,
      ringTimer: null
    };
    state.call = call;
    refreshCallButton();
    showOverlay(peer, t("voice.calling"), { end: true });
    try {
      const { pc, stream } = await createPeerConnection(peer);
      if (state.call !== call) { stream.getTracks().forEach((track) => track.stop()); pc.close(); return; }
      call.pc = pc;
      call.stream = stream;
      const offer = await pc.createOffer({ offerToReceiveAudio: true });
      await pc.setLocalDescription(offer);
      await waitForIceGathering(pc);
      const sdp = pc.localDescription.sdp;
      const signature = await sign(await voiceSdpMessage(
        callId, ctx.getCurrentUser().userId, peer, "offer", sdp));
      if (!sendSignal({ type: "voice:invite", callId, to: peer, sdp, signature })) {
        throw new Error(t("voice.signalingUnavailable"));
      }
      call.phase = "ringing";
      call.ringTimer = setTimeout(() => {
        endCall("voice.noAnswer", { notify: true, signalType: "voice:cancel" });
      }, RING_TIMEOUT_MS);
    } catch (error) {
      cleanupCall();
      ctx.toast(error?.name === "NotAllowedError"
        ? t("voice.micDenied")
        : (error?.message || t("voice.callFailed")));
    }
  }

  // --- Incoming -------------------------------------------------------------
  async function handleIncoming(payload) {
    const peer = payload.from;
    if (state.call) {
      sendSignal({ type: "voice:reject", callId: payload.callId });
      return;
    }
    let peerSigningKey;
    try {
      peerSigningKey = await ctx.verifiedPeerSigningKey(peer);
    } catch {
      // Not SAS/QR-verified on this device: refuse silently, do not ring.
      sendSignal({ type: "voice:reject", callId: payload.callId });
      return;
    }
    const valid = await verify(peerSigningKey, payload.signature,
      await voiceSdpMessage(payload.callId, peer, ctx.getCurrentUser().userId, "offer", payload.sdp));
    if (!valid) {
      sendSignal({ type: "voice:reject", callId: payload.callId });
      return;
    }
    const call = {
      callId: payload.callId, peer, peerSigningKey, role: "callee",
      phase: "incoming", pc: null, stream: null, startedAt: null,
      timer: null, muted: false, relay: false, offerSdp: payload.sdp,
      ringTimer: setTimeout(() => endCall(null), RING_TIMEOUT_MS)
    };
    state.call = call;
    refreshCallButton();
    showOverlay(peer, t("voice.incoming") + " · " + t("voice.verifiedBadge"),
      { answer: true, reject: true });
    ringTone();
  }

  let audioContext = null;
  function ringTone() {
    try {
      audioContext = audioContext || new AudioContext();
      const oscillator = audioContext.createOscillator();
      const gain = audioContext.createGain();
      oscillator.frequency.value = 880;
      gain.gain.value = 0.05;
      oscillator.connect(gain).connect(audioContext.destination);
      oscillator.start();
      oscillator.stop(audioContext.currentTime + 0.4);
    } catch { /* autoplay policy may block; visual ringing still shows */ }
  }

  async function answerCall() {
    const call = state.call;
    if (!call || call.phase !== "incoming") return;
    call.phase = "connecting";
    clearTimeout(call.ringTimer);
    showOverlay(call.peer, t("voice.connecting"), { mute: true, end: true });
    try {
      const { pc, stream } = await createPeerConnection(call.peer);
      if (state.call !== call) { stream.getTracks().forEach((track) => track.stop()); pc.close(); return; }
      call.pc = pc;
      call.stream = stream;
      await pc.setRemoteDescription({ type: "offer", sdp: call.offerSdp });
      for (const candidate of state.pendingIce) {
        await pc.addIceCandidate(candidate).catch(() => {});
      }
      state.pendingIce = [];
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      await waitForIceGathering(pc);
      const sdp = pc.localDescription.sdp;
      const signature = await sign(await voiceSdpMessage(
        call.callId, ctx.getCurrentUser().userId, call.peer, "answer", sdp));
      sendSignal({ type: "voice:answer", callId: call.callId, sdp, signature });
    } catch (error) {
      endCall(null, { notify: true, signalType: "voice:reject" });
      ctx.toast(error?.name === "NotAllowedError"
        ? t("voice.micDenied")
        : (error?.message || t("voice.callFailed")));
    }
  }

  async function handleSignal(payload) {
    if (!payload || typeof payload.type !== "string") return;
    if (payload.type === "voice:incoming") {
      await handleIncoming(payload);
      return;
    }
    const call = state.call;
    if (payload.type === "voice:error") {
      if (call && payload.callId === call.callId) {
        const key = payload.code === "BUSY" ? "voice.busy"
          : payload.code === "RATE_LIMITED" ? "voice.rateLimited"
          : payload.code === "CONTACT_REQUIRED" ? "voice.verifiedOnly"
          : "voice.callFailed";
        endCall(key);
      }
      return;
    }
    if (!call || payload.callId !== call.callId) return;
    if (payload.type === "voice:answer" && call.role === "caller") {
      const valid = await verify(call.peerSigningKey, payload.signature,
        await voiceSdpMessage(call.callId, call.peer, ctx.getCurrentUser().userId, "answer", payload.sdp));
      if (!valid) {
        endCall("voice.signatureInvalid", { notify: true });
        return;
      }
      clearTimeout(call.ringTimer);
      call.phase = "connecting";
      showOverlay(call.peer, t("voice.connecting"), { mute: true, end: true });
      await call.pc.setRemoteDescription({ type: "answer", sdp: payload.sdp });
      for (const candidate of state.pendingIce) {
        await call.pc.addIceCandidate(candidate).catch(() => {});
      }
      state.pendingIce = [];
    } else if (payload.type === "voice:ice") {
      const valid = await verify(call.peerSigningKey, payload.signature,
        await voiceIceMessage(call.callId, call.peer, ctx.getCurrentUser().userId, payload.candidate));
      if (!valid) return;
      const candidate = {
        candidate: payload.candidate,
        sdpMid: payload.sdpMid,
        sdpMLineIndex: payload.sdpMLineIndex
      };
      if (call.pc?.remoteDescription) {
        await call.pc.addIceCandidate(candidate).catch(() => {});
      } else {
        state.pendingIce.push(candidate);
      }
    } else if (payload.type === "voice:reject") {
      endCall("voice.rejected");
    } else if (payload.type === "voice:cancel") {
      endCall("voice.cancelled");
    } else if (payload.type === "voice:end") {
      endCall("voice.ended");
    }
  }

  // --- UI events --------------------------------------------------------------
  callButton.addEventListener("click", () => {
    const peer = ctx.getActivePeerUserId();
    if (peer) startCall(peer);
  });
  answerButton.addEventListener("click", answerCall);
  rejectButton.addEventListener("click", () =>
    endCall(null, { notify: true, signalType: "voice:reject" }));
  endButton.addEventListener("click", () => {
    const call = state.call;
    const signalType = call?.phase === "ringing" && call.role === "caller"
      ? "voice:cancel" : "voice:end";
    endCall(null, { notify: true, signalType });
  });
  muteButton.addEventListener("click", () => {
    const call = state.call;
    if (!call?.stream) return;
    call.muted = !call.muted;
    for (const track of call.stream.getAudioTracks()) track.enabled = !call.muted;
    renderLabels();
  });

  return {
    async start() {
      try {
        const config = await ctx.api("/api/voice/config");
        state.enabled = config.enabled === true;
      } catch {
        state.enabled = false;
      }
      refreshCallButton();
      if (state.enabled) connectSocket();
    },
    stop() {
      state.enabled = false;
      if (state.call) endCall(null, { notify: true });
      disconnectSocket();
      refreshCallButton();
    },
    refresh: refreshCallButton
  };
}
