import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import "fake-indexeddb/auto";
import initFsKeyPruner from "../public/pkg/securechat_fs_key_pruner.js";
import {
  claimDecryptedEvent,
  readMegolmMessageIndex,
  __cryptoV2TestHooks
} from "../public/crypto-v2.js";
import {
  initAsync,
  OlmMachine,
  UserId,
  DeviceId,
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

// In-memory Matrix-style transport: it stores only public device/OTK records
// and opaque to-device ciphertext, then feeds those events into the peer OlmMachine.
class CryptoTransport {
  constructor() {
    this.devices = new Map();
    this.inbox = new Map();
    this.nextEvent = 0;
  }
  key(userId, deviceId) { return userId + "|" + deviceId; }
  async handle(machine, request) {
    const body = typeof request.body === "string" ? JSON.parse(request.body) : (request.body || {});
    let response = {};
    if (request.type === RequestType.KeysUpload) {
      const userId = machine.userId.toString();
      const deviceId = machine.deviceId.toString();
      const key = this.key(userId, deviceId);
      const current = this.devices.get(key) || { deviceKeys: null, oneTimeKeys: new Map(), fallbackKeys: new Map() };
      if (body.device_keys) current.deviceKeys = body.device_keys;
      for (const [id, value] of Object.entries(body.one_time_keys || {})) current.oneTimeKeys.set(id, value);
      for (const [id, value] of Object.entries(body.fallback_keys || {})) current.fallbackKeys.set(id, value);
      this.devices.set(key, current);
      response = {
        one_time_key_counts: {
          signed_curve25519: current.oneTimeKeys.size
        },
        unused_fallback_key_types: current.fallbackKeys.size ? ["signed_curve25519"] : []
      };
    } else if (request.type === RequestType.KeysQuery) {
      const result = {};
      for (const [userId, requested] of Object.entries(body.device_keys || {})) {
        result[userId] = {};
        for (const device of this.devices.values()) {
          if (device.deviceKeys?.user_id !== userId) continue;
          const deviceId = device.deviceKeys.device_id;
          if (Array.isArray(requested) && requested.length && !requested.includes(deviceId)) continue;
          result[userId][deviceId] = device.deviceKeys;
        }
      }
      response = {
        device_keys: result,
        master_keys: {},
        self_signing_keys: {},
        user_signing_keys: {},
        failures: {}
      };
    } else if (request.type === RequestType.KeysClaim) {
      const claimed = {};
      for (const [userId, deviceRequests] of Object.entries(body.one_time_keys || {})) {
        claimed[userId] = {};
        for (const [deviceId, algorithm] of Object.entries(deviceRequests || {})) {
          if (algorithm !== "signed_curve25519") continue;
          const device = this.devices.get(this.key(userId, deviceId));
          if (!device) continue;
          const next = device.oneTimeKeys.entries().next();
          if (!next.done) {
            const [id, value] = next.value;
            device.oneTimeKeys.delete(id);
            claimed[userId][deviceId] = { [id]: value };
          } else {
            const fallback = device.fallbackKeys.entries().next();
            if (!fallback.done) claimed[userId][deviceId] = { [fallback.value[0]]: fallback.value[1] };
          }
        }
      }
      response = { one_time_keys: claimed, failures: {} };
    } else if (request.type === RequestType.ToDevice) {
      const messages = body.messages || {};
      for (const [userId, deviceMap] of Object.entries(messages)) {
        for (const [deviceId, content] of Object.entries(deviceMap || {})) {
          const key = this.key(userId, deviceId);
          const list = this.inbox.get(key) || [];
          list.push({
            id: "event-" + (++this.nextEvent),
            sender: machine.userId.toString(),
            type: request.event_type,
            content,
            origin_server_ts: Date.now()
          });
          this.inbox.set(key, list);
        }
      }
      response = {};
    } else {
      throw new Error("Unsupported outgoing crypto request: " + request.type);
    }
    await machine.markRequestAsSent(request.id, request.type, JSON.stringify(response));
    request.free?.();
  }
  async flush(machine) {
    for (let round = 0; round < 20; round++) {
      const requests = await machine.outgoingRequests();
      if (!requests.length) return;
      for (const request of requests) await this.handle(machine, request);
    }
    throw new Error("Crypto request queue did not settle");
  }
  async sync(machine, { reverse = false } = {}) {
    const key = this.key(machine.userId.toString(), machine.deviceId.toString());
    const queued = [...(this.inbox.get(key) || [])];
    this.inbox.set(key, []);
    const delivered = reverse ? queued.reverse() : queued;
    const events = delivered.map(item => ({
      event_id: "$" + item.id,
      type: item.type,
      sender: item.sender,
      origin_server_ts: item.origin_server_ts,
      content: item.content
    }));
    const localDevice = this.devices.get(key);
    const oneTimeKeyCounts = new Map([["signed_curve25519", localDevice?.oneTimeKeys?.size || 0]]);
    const unusedFallbackKeys = new Set(
      localDevice?.fallbackKeys?.size ? ["signed_curve25519"] : []
    );
    const lists = new DeviceLists([], []);
    try {
      await machine.receiveSyncChanges(
        JSON.stringify(events),
        lists,
        oneTimeKeyCounts,
        unusedFallbackKeys
      );
    } finally {
      lists.free();
    }
    await this.flush(machine);
    return delivered;
  }
}

async function preparePair(transport, alice, bob) {
  for (const machine of [alice.machine, bob.machine]) {
    const queryUsers = [new UserId(alice.userId), new UserId(bob.userId)];
    const query = machine.queryKeysForUsers(queryUsers);
    await transport.handle(machine, query);
    await transport.flush(machine);
    for (const [userId, deviceId] of [
      [alice.userId, alice.deviceId],
      [bob.userId, bob.deviceId]
    ]) {
      const device = await machine.getDevice(new UserId(userId), new DeviceId(deviceId));
      if (device) {
        try { await device.setLocalTrust(LocalTrust.Verified); }
        finally { device.free(); }
      }
    }
    const missingUsers = [new UserId(alice.userId), new UserId(bob.userId)];
    const missing = await machine.getMissingSessions(missingUsers);
    if (missing) await transport.handle(machine, missing);
    await transport.flush(machine);
  }
}

async function shareOneMessageSession(machine, transport, room, alice, bob) {
  const settings = new EncryptionSettings();
  const sharing = CollectStrategy.onlyTrustedDevices();
  const users = [new UserId(alice.userId), new UserId(bob.userId)];
  try {
    settings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
    settings.rotationPeriod = 60n * 60n * 1_000_000n;
    settings.rotationPeriodMessages = 1n;
    settings.sharingStrategy = sharing;
    const requests = await machine.shareRoomKey(room, users, settings);
    for (const request of requests) await transport.handle(machine, request);
  } finally {
    settings.free();
  }
  await transport.flush(machine);
}

test("a new Megolm session can be encrypted before its deferred Olm key-share requests are delivered", async () => {
  await initAsync();
  const transport = new CryptoTransport();
  const alice = { userId: "@alice:securechat.invalid", deviceId: "ALICE_DEFERRED_0001" };
  const bob = { userId: "@bob:securechat.invalid", deviceId: "BOB_DEFERRED_0001" };
  const replayStoreName = "securechat-olm-ack-retry-" + Date.now();
  const replayStorePassphrase = "securechat-test-ack-retry-passphrase";
  const aliceMachine = await OlmMachine.initialize(new UserId(alice.userId), new DeviceId(alice.deviceId));
  let bobMachine = await OlmMachine.initialize(
    new UserId(bob.userId), new DeviceId(bob.deviceId),
    replayStoreName, replayStorePassphrase
  );
  alice.machine = aliceMachine;
  bob.machine = bobMachine;
  const room = new RoomId("!22222222222242228222222222222222:securechat.invalid");
  const roomSettings = new RoomSettings();
  const settings = new EncryptionSettings();
  const sharing = CollectStrategy.onlyTrustedDevices();
  try {
    await transport.flush(aliceMachine);
    await transport.flush(bobMachine);
    await preparePair(transport, alice, bob);
    roomSettings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
    roomSettings.onlyAllowTrustedDevices = true;
    roomSettings.sessionRotationPeriodMessages = 1;
    roomSettings.sessionRotationPeriodMs = 60 * 60 * 1000;
    await aliceMachine.setRoomSettings(room, roomSettings);

    settings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
    settings.rotationPeriod = 60n * 60n * 1_000_000n;
    settings.rotationPeriodMessages = 1n;
    settings.sharingStrategy = sharing;
    const requests = await aliceMachine.shareRoomKey(
      room,
      [new UserId(alice.userId), new UserId(bob.userId)],
      settings
    );
    assert.ok(requests.length > 0, "the SDK must return pending room-key delivery requests");

    const encrypted = JSON.parse(await aliceMachine.encryptRoomEvent(
      room,
      "m.room.message",
      JSON.stringify({ msgtype: "m.text", body: "register-before-delivery" })
    ));
    assert.equal(typeof encrypted.session_id, "string");
    assert.equal(transport.inbox.get(transport.key(bob.userId, bob.deviceId))?.length || 0, 0,
      "the recipient must not receive the room key before the server-side session registration step");

    for (const request of requests) await transport.handle(aliceMachine, request);
    const queued = await transport.sync(bobMachine);
    assert.ok(queued.length > 0, "the deferred Olm-encrypted room key must be delivered after registration");
    assert.ok(queued.every(event => event.type === "m.room.encrypted"));
    const timelineEvent = {
      type: "m.room.encrypted",
      event_id: "$deferred-session",
      sender: alice.userId,
      origin_server_ts: Date.now(),
      room_id: room.toString(),
      content: encrypted
    };
    const decryptSettings = new DecryptionSettings(TrustRequirement.Untrusted);
    try {
      const decrypted = await bobMachine.decryptRoomEvent(JSON.stringify(timelineEvent), room, decryptSettings);
      try {
        const payload = JSON.parse(decrypted.event);
        assert.equal(payload.content.body, "register-before-delivery");
      } finally {
        decrypted.free();
      }
    } finally {
      decryptSettings.free();
    }
  } finally {
    settings.free();
    roomSettings.free();
    room.free();
    aliceMachine.close();
    bobMachine.close();
  }
});

test("real OlmMachine delivers each one-message Megolm session over Olm and decrypts both messages", async () => {
  await initAsync();
  const transport = new CryptoTransport();
  const alice = { userId: "@alice:securechat.invalid", deviceId: "ALICE_DEVICE_0001" };
  const bob = { userId: "@bob:securechat.invalid", deviceId: "BOB_DEVICE_0001" };
  const aliceMachine = await OlmMachine.initialize(new UserId(alice.userId), new DeviceId(alice.deviceId));
  const bobMachine = await OlmMachine.initialize(new UserId(bob.userId), new DeviceId(bob.deviceId));
  alice.machine = aliceMachine;
  bob.machine = bobMachine;
  const room = new RoomId("!11111111111141118111111111111111:securechat.invalid");
  const roomSettings = new RoomSettings();
  try {
    await transport.flush(aliceMachine);
    await transport.flush(bobMachine);
    await preparePair(transport, alice, bob);
    roomSettings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
    roomSettings.onlyAllowTrustedDevices = true;
    roomSettings.sessionRotationPeriodMessages = 1;
    roomSettings.sessionRotationPeriodMs = 60 * 60 * 1000;
    await aliceMachine.setRoomSettings(room, roomSettings);

    const results = [];
    for (const body of ["first forward-secret message", "second forward-secret message"]) {
      await shareOneMessageSession(aliceMachine, transport, room, alice, bob);
      const encrypted = JSON.parse(await aliceMachine.encryptRoomEvent(
        room,
        "m.room.message",
        JSON.stringify({ msgtype: "m.text", body })
      ));
      results.push({ body, encrypted });
      const queued = await transport.sync(bobMachine);
      assert.ok(queued.length > 0, "recipient must receive an encrypted Olm to-device key event");
      assert.ok(queued.every(event => event.type === "m.room.encrypted"));
      assert.ok(queued.every(event => event.content.algorithm === "m.olm.v1.curve25519-aes-sha2"));
      const timelineEvent = {
        type: "m.room.encrypted",
        event_id: "$" + results.length,
        sender: alice.userId,
        origin_server_ts: Date.now(),
        room_id: room.toString(),
        content: encrypted
      };
      const decryptSettings = new DecryptionSettings(TrustRequirement.Untrusted);
      try {
        const decrypted = await bobMachine.decryptRoomEvent(JSON.stringify(timelineEvent), room, decryptSettings);
        try {
          const payload = JSON.parse(decrypted.event);
          assert.equal(payload.content.body, body);
        } finally {
          decrypted.free();
        }
      } finally {
        decryptSettings.free();
      }
    }

    assert.notEqual(
      results[0].encrypted.session_id,
      results[1].encrypted.session_id,
      "a Megolm session ID must never cover more than one message"
    );
  } finally {
    roomSettings.free();
    room.free();
    aliceMachine.close();
    bobMachine.close();
  }
});

// Multi-device preparation mirrors the production fan-out requirement: every
// independent device must establish its own Olm session and be explicitly
// trusted before the sender distributes a one-message Megolm key.
async function prepareMultiDevice(transport, machines) {
  const userIds = [...new Set(machines.map(machine => machine.userId.toString()))];
  for (const machine of machines) {
    // WASM wrapper values are owned by the SDK call; create fresh wrappers
    // for every machine instead of sharing one JS array across devices.
    const query = machine.queryKeysForUsers(userIds.map(id => new UserId(id)));
    await transport.handle(machine, query);
    await transport.flush(machine);
  }

  for (const machine of machines) {
    for (const userId of userIds) {
      for (const record of transport.devices.values()) {
        if (record.deviceKeys?.user_id !== userId) continue;
        const deviceId = record.deviceKeys.device_id;
        const device = await machine.getDevice(new UserId(userId), new DeviceId(deviceId));
        if (!device) continue;
        try { await device.setLocalTrust(LocalTrust.Verified); }
        finally { device.free(); }
      }
    }
    const missing = await machine.getMissingSessions(userIds.map(id => new UserId(id)));
    if (missing) await transport.handle(machine, missing);
    await transport.flush(machine);
  }
}

test("Olm Double Ratchet distributes a fresh one-message room key to two independent recipient devices", async () => {
  await initAsync();
  const transport = new CryptoTransport();
  const alice = { userId: "@alice:securechat.invalid", deviceIds: ["ALICE_DEVICE_0001", "ALICE_DEVICE_0002"] };
  const bob = { userId: "@bob:securechat.invalid", deviceIds: ["BOB_DEVICE_0001", "BOB_DEVICE_0002"] };
  const descriptors = [
    ...alice.deviceIds.map(deviceId => ({ userId: alice.userId, deviceId })),
    ...bob.deviceIds.map(deviceId => ({ userId: bob.userId, deviceId }))
  ];
  const machines = [];
  const room = new RoomId("!22222222222242228222222222222222:securechat.invalid");
  const roomSettings = new RoomSettings();

  try {
    for (const descriptor of descriptors) {
      const machine = await OlmMachine.initialize(
        new UserId(descriptor.userId),
        new DeviceId(descriptor.deviceId)
      );
      machines.push(machine);
      await transport.flush(machine);
    }

    await prepareMultiDevice(transport, machines);
    const sender = machines[0];
    roomSettings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
    roomSettings.onlyAllowTrustedDevices = true;
    roomSettings.sessionRotationPeriodMessages = 1;
    roomSettings.sessionRotationPeriodMs = 60 * 60 * 1000;
    await sender.setRoomSettings(room, roomSettings);

    const messageBody = "multi-device forward-secrecy integration check";
    const aliceIdentity = { userId: alice.userId };
    const bobIdentity = { userId: bob.userId };
    await shareOneMessageSession(sender, transport, room, aliceIdentity, bobIdentity);
    const encrypted = JSON.parse(await sender.encryptRoomEvent(
      room,
      "m.room.message",
      JSON.stringify({ msgtype: "m.text", body: messageBody })
    ));

    const recipientMachines = machines.filter(machine => machine.userId.toString() === bob.userId);
    assert.equal(recipientMachines.length, 2);
    for (let index = 0; index < recipientMachines.length; index++) {
      const recipient = recipientMachines[index];
      const queued = await transport.sync(recipient);
      assert.ok(queued.length > 0, "each independent recipient device must receive its own Olm-encrypted room key");
      assert.ok(queued.every(event => event.type === "m.room.encrypted"));
      assert.ok(queued.every(event => event.content.algorithm === "m.olm.v1.curve25519-aes-sha2"));

      const timelineEvent = {
        type: "m.room.encrypted",
        event_id: "$multi-device-" + index,
        sender: alice.userId,
        origin_server_ts: Date.now(),
        room_id: room.toString(),
        content: encrypted
      };
      const decryptSettings = new DecryptionSettings(TrustRequirement.Untrusted);
      try {
        const decrypted = await recipient.decryptRoomEvent(
          JSON.stringify(timelineEvent),
          room,
          decryptSettings
        );
        try {
          const payload = JSON.parse(decrypted.event);
          assert.equal(payload.content.body, messageBody);
        } finally {
          decrypted.free();
        }
      } finally {
        decryptSettings.free();
      }
    }
  } finally {
    roomSettings.free();
    room.free();
    for (const machine of machines) {
      try { machine.close(); } catch {}
    }
  }
});

test("Olm Double Ratchet accepts delayed to-device key events out of order", async () => {
  await initAsync();
  const transport = new CryptoTransport();
  const alice = { userId: "@alice:securechat.invalid", deviceId: "ALICE_ORDER_DEVICE_01" };
  const bob = { userId: "@bob:securechat.invalid", deviceId: "BOB_ORDER_DEVICE_01" };
  const aliceMachine = await OlmMachine.initialize(new UserId(alice.userId), new DeviceId(alice.deviceId));
  const bobMachine = await OlmMachine.initialize(new UserId(bob.userId), new DeviceId(bob.deviceId));
  alice.machine = aliceMachine;
  bob.machine = bobMachine;
  const room = new RoomId("!33333333333343338333333333333333:securechat.invalid");
  const roomSettings = new RoomSettings();

  async function sendOne(body) {
    await shareOneMessageSession(aliceMachine, transport, room, alice, bob);
    return JSON.parse(await aliceMachine.encryptRoomEvent(
      room,
      "m.room.message",
      JSON.stringify({ msgtype: "m.text", body })
    ));
  }

  async function decryptOne(encrypted, body, eventNumber) {
    const timelineEvent = {
      type: "m.room.encrypted",
      event_id: "$out-of-order-" + eventNumber,
      sender: alice.userId,
      origin_server_ts: Date.now(),
      room_id: room.toString(),
      content: encrypted
    };
    const settings = new DecryptionSettings(TrustRequirement.Untrusted);
    try {
      const decrypted = await bobMachine.decryptRoomEvent(JSON.stringify(timelineEvent), room, settings);
      try {
        assert.equal(JSON.parse(decrypted.event).content.body, body);
      } finally {
        decrypted.free();
      }
    } finally {
      settings.free();
    }
  }

  try {
    await transport.flush(aliceMachine);
    await transport.flush(bobMachine);
    await preparePair(transport, alice, bob);
    roomSettings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
    roomSettings.onlyAllowTrustedDevices = true;
    roomSettings.sessionRotationPeriodMessages = 1;
    roomSettings.sessionRotationPeriodMs = 60 * 60 * 1000;
    await aliceMachine.setRoomSettings(room, roomSettings);

    // Establish the initial Olm session before intentionally reordering later
    // ratchet messages. Reversing the very first pre-key event tests a different
    // condition because the receiver has not yet established an Olm session.
    const firstBody = "establish initial Olm session";
    const firstEncrypted = await sendOne(firstBody);
    const initialEvents = await transport.sync(bobMachine);
    assert.ok(initialEvents.length > 0);
    await decryptOne(firstEncrypted, firstBody, 1);

    const secondBody = "second ratchet message";
    const thirdBody = "third ratchet message";
    const secondEncrypted = await sendOne(secondBody);
    const thirdEncrypted = await sendOne(thirdBody);

    const reordered = await transport.sync(bobMachine, { reverse: true });
    assert.equal(reordered.length, 2, "two delayed key messages should be delivered in reverse order");
    assert.equal(reordered[0].type, "m.room.encrypted");
    assert.equal(reordered[1].type, "m.room.encrypted");

    await decryptOne(thirdEncrypted, thirdBody, 3);
    await decryptOne(secondEncrypted, secondBody, 2);
  } finally {
    roomSettings.free();
    room.free();
    aliceMachine.close();
    bobMachine.close();
  }
});

test("Olm inbound ratchet state survives closing and reopening the encrypted IndexedDB store", async () => {
  await initAsync();
  const transport = new CryptoTransport();
  const alice = { userId: "@alice:securechat.invalid", deviceId: "ALICE_RESTART_DEVICE_01" };
  const bob = { userId: "@bob:securechat.invalid", deviceId: "BOB_RESTART_DEVICE_01" };
  const storeName = "securechat-fs-restart-" + Date.now();
  const storePassphrase = "test-only-store-passphrase-not-used-in-production-0001";
  const aliceMachine = await OlmMachine.initialize(
    new UserId(alice.userId),
    new DeviceId(alice.deviceId),
    storeName + "-alice",
    storePassphrase + "-alice"
  );
  let bobMachine = await OlmMachine.initialize(
    new UserId(bob.userId),
    new DeviceId(bob.deviceId),
    storeName + "-bob",
    storePassphrase + "-bob"
  );
  alice.machine = aliceMachine;
  bob.machine = bobMachine;
  const room = new RoomId("!44444444444444448444444444444444:securechat.invalid");
  const roomSettings = new RoomSettings();

  async function sendAndDecrypt(body, eventNumber) {
    await shareOneMessageSession(aliceMachine, transport, room, alice, bob);
    const encrypted = JSON.parse(await aliceMachine.encryptRoomEvent(
      room,
      "m.room.message",
      JSON.stringify({ msgtype: "m.text", body })
    ));
    const keyEvents = await transport.sync(bobMachine);
    assert.ok(keyEvents.length > 0, "recipient must receive a fresh Olm-encrypted room key");
    assert.ok(keyEvents.every(event => event.content.algorithm === "m.olm.v1.curve25519-aes-sha2"));
    const timelineEvent = {
      type: "m.room.encrypted",
      event_id: "$restart-" + eventNumber,
      sender: alice.userId,
      origin_server_ts: Date.now(),
      room_id: room.toString(),
      content: encrypted
    };
    const settings = new DecryptionSettings(TrustRequirement.Untrusted);
    try {
      const decrypted = await bobMachine.decryptRoomEvent(JSON.stringify(timelineEvent), room, settings);
      try {
        assert.equal(JSON.parse(decrypted.event).content.body, body);
      } finally {
        decrypted.free();
      }
    } finally {
      settings.free();
    }
  }

  try {
    await transport.flush(aliceMachine);
    await transport.flush(bobMachine);
    await preparePair(transport, alice, bob);
    roomSettings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
    roomSettings.onlyAllowTrustedDevices = true;
    roomSettings.sessionRotationPeriodMessages = 1;
    roomSettings.sessionRotationPeriodMs = 60 * 60 * 1000;
    await aliceMachine.setRoomSettings(room, roomSettings);

    await sendAndDecrypt("message before receiver restart", 1);
    bobMachine.close();

    // Reopen the same encrypted IndexedDB store with the same device identity
    // and passphrase. The next Olm message must advance the restored inbound
    // Double Ratchet rather than relying on an in-memory session.
    bobMachine = await OlmMachine.initialize(
      new UserId(bob.userId),
      new DeviceId(bob.deviceId),
      storeName + "-bob",
      storePassphrase + "-bob"
    );
    bob.machine = bobMachine;
    await sendAndDecrypt("message after receiver restart", 2);
  } finally {
    roomSettings.free();
    room.free();
    try { bobMachine.close(); } catch {}
    try { aliceMachine.close(); } catch {}
  }
});


test("queued Olm room-key events are delivered and decrypt after both peers restart", async () => {
  await initAsync();
  const transport = new CryptoTransport();
  const alice = { userId: "@alice:securechat.invalid", deviceId: "ALICE_OFFLINE_DEVICE_01" };
  const bob = { userId: "@bob:securechat.invalid", deviceId: "BOB_OFFLINE_DEVICE_01" };
  const storeName = "securechat-fs-offline-" + Date.now();
  const storePassphrase = "test-only-offline-passphrase-not-used-in-production-0001";
  let aliceMachine = await OlmMachine.initialize(
    new UserId(alice.userId), new DeviceId(alice.deviceId),
    storeName + "-alice", storePassphrase + "-alice"
  );
  let bobMachine = await OlmMachine.initialize(
    new UserId(bob.userId), new DeviceId(bob.deviceId),
    storeName + "-bob", storePassphrase + "-bob"
  );
  alice.machine = aliceMachine;
  bob.machine = bobMachine;
  const room = new RoomId("!77777777777747778777777777777777:securechat.invalid");
  const roomSettings = new RoomSettings();

  async function encrypt(body) {
    await shareOneMessageSession(aliceMachine, transport, room, alice, bob);
    return JSON.parse(await aliceMachine.encryptRoomEvent(
      room, "m.room.message", JSON.stringify({ msgtype: "m.text", body })
    ));
  }

  async function decrypt(encrypted, body, eventId) {
    const timelineEvent = {
      type: "m.room.encrypted",
      event_id: eventId,
      sender: alice.userId,
      origin_server_ts: Date.now(),
      room_id: room.toString(),
      content: encrypted
    };
    const settings = new DecryptionSettings(TrustRequirement.Untrusted);
    try {
      const result = await bobMachine.decryptRoomEvent(JSON.stringify(timelineEvent), room, settings);
      try { assert.equal(JSON.parse(result.event).content.body, body); }
      finally { result.free(); }
    } finally { settings.free(); }
  }

  try {
    await transport.flush(aliceMachine);
    await transport.flush(bobMachine);
    await preparePair(transport, alice, bob);
    roomSettings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
    roomSettings.onlyAllowTrustedDevices = true;
    roomSettings.sessionRotationPeriodMessages = 1;
    roomSettings.sessionRotationPeriodMs = 60 * 60 * 1000;
    await aliceMachine.setRoomSettings(room, roomSettings);

    const firstEncrypted = await encrypt("online handshake before offline period");
    const firstEvents = await transport.sync(bobMachine);
    assert.ok(firstEvents.length > 0);
    await decrypt(firstEncrypted, "online handshake before offline period", "$offline-1");

    // Bob goes offline after the Olm session has been established. Alice sends
    // another message and the opaque room-key event remains queued server-side.
    bobMachine.close();
    const offlineEncrypted = await encrypt("message queued while Bob is offline");
    aliceMachine.close();

    bobMachine = await OlmMachine.initialize(
      new UserId(bob.userId), new DeviceId(bob.deviceId),
      storeName + "-bob", storePassphrase + "-bob"
    );
    aliceMachine = await OlmMachine.initialize(
      new UserId(alice.userId), new DeviceId(alice.deviceId),
      storeName + "-alice", storePassphrase + "-alice"
    );

    const recoveredEvents = await transport.sync(bobMachine);
    assert.ok(recoveredEvents.length > 0, "queued room-key events must be delivered after the recipient restarts");
    assert.ok(recoveredEvents.every(event => event.type === "m.room.encrypted"));
    assert.ok(recoveredEvents.every(event => event.content.algorithm === "m.olm.v1.curve25519-aes-sha2"));
    const messageTypes = recoveredEvents.flatMap(event =>
      Object.values(event.content.ciphertext || {}).map(ciphertext => ciphertext.type)
    );
    assert.ok(messageTypes.length > 0);
    assert.ok(
      messageTypes.every(type => type === 0 || type === 1),
      "recovered Olm ciphertext must use a defined pre-key or normal message type"
    );
    await decrypt(offlineEncrypted, "message queued while Bob is offline", "$offline-2");
  } finally {
    roomSettings.free();
    room.free();
    try { bobMachine.close(); } catch {}
    try { aliceMachine.close(); } catch {}
  }
});


test("Olm to-device duplicate delivery is idempotent and Megolm timeline replay is rejected", async () => {
  await initAsync();
  const transport = new CryptoTransport();
  const alice = { userId: "@alice:securechat.invalid", deviceId: "ALICE_REPLAY_DEVICE_01" };
  const bob = { userId: "@bob:securechat.invalid", deviceId: "BOB_REPLAY_DEVICE_01" };
  const aliceMachine = await OlmMachine.initialize(new UserId(alice.userId), new DeviceId(alice.deviceId));
  const bobMachine = await OlmMachine.initialize(new UserId(bob.userId), new DeviceId(bob.deviceId));
  alice.machine = aliceMachine;
  bob.machine = bobMachine;
  const room = new RoomId("!55555555555545558555555555555555:securechat.invalid");
  const roomSettings = new RoomSettings();

  try {
    await transport.flush(aliceMachine);
    await transport.flush(bobMachine);
    await preparePair(transport, alice, bob);
    roomSettings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
    roomSettings.onlyAllowTrustedDevices = true;
    roomSettings.sessionRotationPeriodMessages = 1;
    roomSettings.sessionRotationPeriodMs = 60 * 60 * 1000;
    await aliceMachine.setRoomSettings(room, roomSettings);

    await shareOneMessageSession(aliceMachine, transport, room, alice, bob);
    const encrypted = JSON.parse(await aliceMachine.encryptRoomEvent(
      room,
      "m.room.message",
      JSON.stringify({ msgtype: "m.text", body: "replay protection check" })
    ));

    const inboxKey = transport.key(bob.userId, bob.deviceId);
    const pending = [...(transport.inbox.get(inboxKey) || [])];
    assert.ok(pending.length > 0, "recipient must have a queued encrypted room-key event");
    const duplicateEvents = pending.map(item => ({
      event_id: "$" + item.id,
      type: item.type,
      sender: item.sender,
      origin_server_ts: item.origin_server_ts,
      content: item.content
    }));
    assert.ok(duplicateEvents.every(event => event.content.algorithm === "m.olm.v1.curve25519-aes-sha2"));

    // Deliver the exact same server event ID and ciphertext twice. A duplicate
    // sync batch must not corrupt the Olm ratchet or create a second session.
    const deviceLists = new DeviceLists([], []);
    try {
      await bobMachine.receiveSyncChanges(
        JSON.stringify(duplicateEvents),
        deviceLists,
        new Map([["signed_curve25519", 50]]),
        new Set()
      );
      await transport.flush(bobMachine);

      // Simulate the server ACK failing after the client persisted Olm state:
      // restart from the same encrypted store, then receive the same inbox IDs
      // and ciphertext again. The SDK must tolerate the redelivery.
      bobMachine.close();
      bobMachine = await OlmMachine.initialize(
        new UserId(bob.userId), new DeviceId(bob.deviceId),
        replayStoreName, replayStorePassphrase
      );
      bob.machine = bobMachine;
      await bobMachine.receiveSyncChanges(
        JSON.stringify(duplicateEvents),
        deviceLists,
        new Map([["signed_curve25519", 50]]),
        new Set()
      );
      await transport.flush(bobMachine);
    } finally {
      deviceLists.free();
    }
    transport.inbox.set(inboxKey, []);

    const timelineEvent = {
      type: "m.room.encrypted",
      event_id: "$replay-protected-message",
      sender: alice.userId,
      origin_server_ts: Date.now(),
      room_id: room.toString(),
      content: encrypted
    };
    const settings = new DecryptionSettings(TrustRequirement.Untrusted);
    try {
      const first = await bobMachine.decryptRoomEvent(JSON.stringify(timelineEvent), room, settings);
      try {
        assert.equal(JSON.parse(first.event).content.body, "replay protection check");
      } finally {
        first.free();
      }

      // The Matrix SDK decryptor is deliberately a cryptographic primitive,
      // not an application-level event deduplicator. SecureChat must persist a
      // ciphertext fingerprint after validation and reject it on later delivery.
      // The same server event ID must remain decryptable after a full
      // history reload or duplicate delivery, including after app restart.
      await claimDecryptedEvent("bob", room.toString(), alice.userId, timelineEvent.event_id, encrypted);
      await claimDecryptedEvent("bob", room.toString(), alice.userId, timelineEvent.event_id, encrypted);
      // Reusing the ciphertext under a different server message ID is a replay.
      await assert.rejects(
        () => claimDecryptedEvent("bob", room.toString(), alice.userId, "$replayed-as-new-message", encrypted),
        error => error?.code === "CRYPTO_MESSAGE_REPLAY",
        "SecureChat must reject the same Megolm ciphertext when attached to a new event ID"
      );
    } finally {
      settings.free();
    }
  } finally {
    roomSettings.free();
    room.free();
    aliceMachine.close();
    bobMachine.close();
  }
});



test("concurrent sends from two sender devices reach and decrypt on both recipient devices", async () => {
  await initAsync();
  const transport = new CryptoTransport();
  const alice = { userId: "@alice:securechat.invalid", deviceIds: ["ALICE_CONCURRENT_0001", "ALICE_CONCURRENT_0002"] };
  const bob = { userId: "@bob:securechat.invalid", deviceIds: ["BOB_CONCURRENT_0001", "BOB_CONCURRENT_0002"] };
  const descriptors = [
    ...alice.deviceIds.map(deviceId => ({ userId: alice.userId, deviceId })),
    ...bob.deviceIds.map(deviceId => ({ userId: bob.userId, deviceId }))
  ];
  const machines = [];
  const room = new RoomId("!66666666666646668666666666666666:securechat.invalid");
  const roomSettings = new RoomSettings();

  try {
    for (const descriptor of descriptors) {
      const machine = await OlmMachine.initialize(
        new UserId(descriptor.userId),
        new DeviceId(descriptor.deviceId)
      );
      machines.push(machine);
      await transport.flush(machine);
    }
    await prepareMultiDevice(transport, machines);

    const senders = machines.filter(machine => machine.userId.toString() === alice.userId);
    const recipients = machines.filter(machine => machine.userId.toString() === bob.userId);
    assert.equal(senders.length, 2);
    assert.equal(recipients.length, 2);

    for (const sender of senders) {
      roomSettings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
      roomSettings.onlyAllowTrustedDevices = true;
      roomSettings.sessionRotationPeriodMessages = 1;
      roomSettings.sessionRotationPeriodMs = 60 * 60 * 1000;
      await sender.setRoomSettings(room, roomSettings);
    }

    // Two independent device ratchets send at the same time. Each sender gets
    // its own one-message Megolm session; each recipient must receive both keys.
    const sent = await Promise.all(senders.map(async (sender, index) => {
      await shareOneMessageSession(sender, transport, room, alice, bob);
      const body = "concurrent-device-message-" + index;
      const encrypted = JSON.parse(await sender.encryptRoomEvent(
        room,
        "m.room.message",
        JSON.stringify({ msgtype: "m.text", body })
      ));
      return { sender, body, encrypted, index };
    }));

    for (const recipient of recipients) {
      const queued = await transport.sync(recipient, { reverse: true });
      assert.equal(queued.length, 2, "both independently sent room keys must arrive");
      assert.ok(queued.every(event => event.type === "m.room.encrypted"));
      assert.ok(queued.every(event => event.content.algorithm === "m.olm.v1.curve25519-aes-sha2"));

      // Decrypt in reverse order to exercise independent sender ratchets and
      // out-of-order delivery at each receiving device.
      for (const item of [...sent].reverse()) {
        const timelineEvent = {
          type: "m.room.encrypted",
          event_id: "$concurrent-" + item.index,
          sender: alice.userId,
          origin_server_ts: Date.now(),
          room_id: room.toString(),
          content: item.encrypted
        };
        const settings = new DecryptionSettings(TrustRequirement.Untrusted);
        try {
          const decrypted = await recipient.decryptRoomEvent(
            JSON.stringify(timelineEvent),
            room,
            settings
          );
          try {
            assert.equal(JSON.parse(decrypted.event).content.body, item.body);
          } finally {
            decrypted.free();
          }
        } finally {
          settings.free();
        }
      }
    }

    assert.notEqual(
      sent[0].encrypted.session_id,
      sent[1].encrypted.session_id,
      "concurrent sender devices must not reuse a Megolm session ID"
    );
  } finally {
    roomSettings.free();
    room.free();
    for (const machine of machines) {
      try { machine.close(); } catch {}
    }
  }
});


test("revoked offline device receives no fresh Megolm key while surviving device continues decrypting", async () => {
  await initAsync();
  const transport = new CryptoTransport();
  const alice = { userId: "@alice:securechat.invalid", deviceId: "ALICE_REVOKE_0001" };
  const bob = { userId: "@bob:securechat.invalid", deviceIds: ["BOB_REVOKE_0001", "BOB_REVOKE_0002"] };
  const descriptors = [
    alice,
    ...bob.deviceIds.map(deviceId => ({ userId: bob.userId, deviceId }))
  ];
  const machines = [];
  const room = new RoomId("!77777777777747778777777777777777:securechat.invalid");
  const roomSettings = new RoomSettings();
  const aliceMachineRef = { userId: alice.userId };
  const bobRef = { userId: bob.userId };

  const decryptBody = async (machine, encrypted, eventId) => {
    const event = {
      type: "m.room.encrypted",
      event_id: eventId,
      sender: alice.userId,
      origin_server_ts: Date.now(),
      room_id: room.toString(),
      content: encrypted
    };
    const settings = new DecryptionSettings(TrustRequirement.Untrusted);
    try {
      const decrypted = await machine.decryptRoomEvent(JSON.stringify(event), room, settings);
      try { return JSON.parse(decrypted.event).content.body; }
      finally { decrypted.free(); }
    } finally {
      settings.free();
    }
  };

  try {
    for (const descriptor of descriptors) {
      const machine = await OlmMachine.initialize(
        new UserId(descriptor.userId),
        new DeviceId(descriptor.deviceId)
      );
      machines.push(machine);
      await transport.flush(machine);
    }
    await prepareMultiDevice(transport, machines);
    const bobMachines = machines.filter(machine => machine.userId.toString() === bob.userId);
    assert.equal(bobMachines.length, 2);

    roomSettings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
    roomSettings.onlyAllowTrustedDevices = true;
    roomSettings.sessionRotationPeriodMessages = 1;
    roomSettings.sessionRotationPeriodMs = 60 * 60 * 1000;
    const aliceMachine = machines[0];
    await aliceMachine.setRoomSettings(room, roomSettings);

    // Establish an initial room session. The second Bob device is deliberately
    // left offline with its initial room-key event still queued.
    await shareOneMessageSession(aliceMachine, transport, room, aliceMachineRef, bobRef);
    const firstEncrypted = JSON.parse(await aliceMachine.encryptRoomEvent(
      room,
      "m.room.message",
      JSON.stringify({ msgtype: "m.text", body: "before device revocation" })
    ));
    const survivorInbox = await transport.sync(bobMachines[0]);
    assert.ok(survivorInbox.length > 0);
    assert.equal(await decryptBody(bobMachines[0], firstEncrypted, "$before-revoke"), "before device revocation");
    assert.ok((transport.inbox.get(transport.key(bob.userId, bob.deviceIds[1])) || []).length > 0,
      "offline device should have a pending initial key before revocation");

    // Model the Worker revocation transaction: mark the device revoked, remove
    // its pending inbox and prekeys, and make it disappear from key queries.
    const revokedKey = transport.key(bob.userId, bob.deviceIds[1]);
    transport.devices.delete(revokedKey);
    transport.inbox.delete(revokedKey);

    // Exercise the same durable epoch-application helper used by syncCryptoV2.
    // This invalidates the outbound session and marks device lists dirty before
    // storing the new epoch; the revoked device has already been removed server-side.
    await __cryptoV2TestHooks.applyRevocationEpochs(
      { machine: aliceMachine },
      [{ conversation_id: "77777777-7777-4777-8777-777777777777", epoch: 2 }]
    );
    const refresh = aliceMachine.queryKeysForUsers([new UserId(bob.userId)]);
    await transport.handle(aliceMachine, refresh);
    await transport.flush(aliceMachine);

    await shareOneMessageSession(aliceMachine, transport, room, aliceMachineRef, bobRef);
    const secondEncrypted = JSON.parse(await aliceMachine.encryptRoomEvent(
      room,
      "m.room.message",
      JSON.stringify({ msgtype: "m.text", body: "after device revocation" })
    ));
    assert.notEqual(firstEncrypted.session_id, secondEncrypted.session_id,
      "revocation must force a new Megolm session");

    const newKeyEvents = await transport.sync(bobMachines[0]);
    assert.ok(newKeyEvents.length > 0, "the surviving device must receive a fresh Olm-encrypted room key");
    assert.equal(await decryptBody(bobMachines[0], secondEncrypted, "$after-revoke"), "after device revocation");
    assert.equal((transport.inbox.get(revokedKey) || []).length, 0,
      "the revoked offline device must not retain or receive a fresh room key");
    assert.equal(transport.devices.has(revokedKey), false,
      "the revoked device must be absent from future device-key queries");

    await assert.rejects(
      decryptBody(bobMachines[1], secondEncrypted, "$revoked-device-after-revoke"),
      "the revoked device, which never received the new room key, must not decrypt the new message"
    );
  } finally {
    roomSettings.free();
    room.free();
    for (const machine of machines) {
      try { machine.close(); } catch {}
    }
  }
});


test("lost-device replacement establishes fresh Olm state and replenishes its One-Time PreKeys", async () => {
  await initAsync();
  const transport = new CryptoTransport();
  const alice = { userId: "@alice:securechat.invalid", deviceId: "ALICE_REPLACE_0001" };
  const bob = {
    userId: "@bob:securechat.invalid",
    oldDeviceId: "BOB_LOST_0001",
    replacementDeviceId: "BOB_REPLACEMENT_0001"
  };
  const aliceMachine = await OlmMachine.initialize(new UserId(alice.userId), new DeviceId(alice.deviceId));
  const lostMachine = await OlmMachine.initialize(new UserId(bob.userId), new DeviceId(bob.oldDeviceId));
  let replacementMachine = null;
  const room = new RoomId("!99999999999949998999999999999999:securechat.invalid");
  const roomSettings = new RoomSettings();

  const decryptBody = async (machine, encrypted, eventId) => {
    const event = {
      type: "m.room.encrypted",
      event_id: eventId,
      sender: alice.userId,
      origin_server_ts: Date.now(),
      room_id: room.toString(),
      content: encrypted
    };
    const settings = new DecryptionSettings(TrustRequirement.Untrusted);
    try {
      const decrypted = await machine.decryptRoomEvent(JSON.stringify(event), room, settings);
      try { return JSON.parse(decrypted.event).content.body; }
      finally { decrypted.free(); }
    } finally { settings.free(); }
  };

  try {
    await transport.flush(aliceMachine);
    await transport.flush(lostMachine);
    await preparePair(transport, alice, { userId: bob.userId, deviceId: bob.oldDeviceId });
    roomSettings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
    roomSettings.onlyAllowTrustedDevices = true;
    roomSettings.sessionRotationPeriodMessages = 1;
    roomSettings.sessionRotationPeriodMs = 60 * 60 * 1000;
    await aliceMachine.setRoomSettings(room, roomSettings);

    await shareOneMessageSession(
      aliceMachine, transport, room,
      { userId: alice.userId }, { userId: bob.userId }
    );
    const beforeReplacement = JSON.parse(await aliceMachine.encryptRoomEvent(
      room, "m.room.message",
      JSON.stringify({ msgtype: "m.text", body: "message before device loss" })
    ));
    const oldInbox = await transport.sync(lostMachine);
    assert.ok(oldInbox.length > 0);
    assert.equal(await decryptBody(lostMachine, beforeReplacement, "$before-device-loss"),
      "message before device loss");

    // Simulate loss and server-side revocation: old public keys, unused prekeys,
    // and pending Olm inbox entries are no longer available to any sender.
    const lostKey = transport.key(bob.userId, bob.oldDeviceId);
    transport.devices.delete(lostKey);
    transport.inbox.delete(lostKey);

    replacementMachine = await OlmMachine.initialize(
      new UserId(bob.userId), new DeviceId(bob.replacementDeviceId)
    );
    await transport.flush(replacementMachine);
    const replacementKey = transport.key(bob.userId, bob.replacementDeviceId);
    const replacementRecord = transport.devices.get(replacementKey);
    assert.ok(replacementRecord?.oneTimeKeys?.size > 0,
      "a replacement device must publish fresh signed One-Time PreKeys");
    const initialPreKeyCount = replacementRecord.oneTimeKeys.size;

    await prepareMultiDevice(transport, [aliceMachine, replacementMachine]);
    const afterClaimCount = transport.devices.get(replacementKey).oneTimeKeys.size;
    assert.ok(afterClaimCount < initialPreKeyCount,
      "first-contact Olm establishment must consume a replacement-device One-Time PreKey");

    // A subsequent sync reports the actual remaining count to OlmMachine. It
    // must replenish the depleted pool through the normal signed upload path.
    await transport.sync(replacementMachine);
    const replenishedCount = transport.devices.get(replacementKey).oneTimeKeys.size;
    assert.ok(replenishedCount > afterClaimCount,
      "the replacement device must replenish its One-Time PreKeys after depletion");

    await aliceMachine.invalidateGroupSession(room);
    await aliceMachine.markAllTrackedUsersAsDirty();
    const refresh = aliceMachine.queryKeysForUsers([new UserId(bob.userId)]);
    await transport.handle(aliceMachine, refresh);
    await transport.flush(aliceMachine);

    await shareOneMessageSession(
      aliceMachine, transport, room,
      { userId: alice.userId }, { userId: bob.userId }
    );
    const afterReplacement = JSON.parse(await aliceMachine.encryptRoomEvent(
      room, "m.room.message",
      JSON.stringify({ msgtype: "m.text", body: "message after device replacement" })
    ));
    const replacementInbox = await transport.sync(replacementMachine);
    assert.ok(replacementInbox.length > 0,
      "the replacement device must receive a new Olm-encrypted Megolm key");
    assert.equal(await decryptBody(replacementMachine, afterReplacement, "$after-device-replacement"),
      "message after device replacement");
    assert.equal(transport.devices.has(lostKey), false);
    assert.equal((transport.inbox.get(lostKey) || []).length, 0);
    await assert.rejects(
      decryptBody(lostMachine, afterReplacement, "$lost-device-after-replacement"),
      "the lost device must not decrypt messages sent after revocation and replacement"
    );
  } finally {
    roomSettings.free();
    room.free();
    try { aliceMachine.close(); } catch {}
    try { lostMachine.close(); } catch {}
    try { replacementMachine?.close(); } catch {}
  }
});

test("revocation epoch application is monotonic, invalidates before dirty marking, and retries failed marking", async () => {
  await initAsync();
  const conversationId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const secondConversationId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const log = [];
  const readEpoch = async id => {
    const db = await new Promise((resolve, reject) => {
      const request = indexedDB.open("securechat-crypto-v2-vault", 7);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    try {
      return await new Promise((resolve, reject) => {
        const request = db.transaction("revocation-epochs", "readonly")
          .objectStore("revocation-epochs").get(id);
        request.onsuccess = () => resolve(request.result || null);
        request.onerror = () => reject(request.error);
      });
    } finally { db.close(); }
  };
  let failDirty = false;
  let failInvalidate = false;
  let expectedPersistedEpoch = null;
  const context = {
    machine: {
      async invalidateGroupSession(room) {
        log.push(["invalidate", room.toString()]);
        if (failInvalidate) throw new Error("simulated room-session invalidation failure");
      },
      async markAllTrackedUsersAsDirty() {
        log.push(["dirty"]);
        if (failDirty) throw new Error("simulated dirty-list persistence failure");
        assert.equal((await readEpoch(conversationId))?.epoch ?? null, expectedPersistedEpoch,
          "the new epoch must not be persisted before invalidation and dirty marking complete");
      }
    }
  };

  assert.equal(await __cryptoV2TestHooks.applyRevocationEpochs(context, [
    { conversation_id: conversationId, epoch: 1 }
  ]), true);
  assert.deepEqual(log, [["invalidate", "!aaaaaaaaaaaa4aaa8aaaaaaaaaaaaaaa:securechat.invalid"], ["dirty"]]);
  assert.deepEqual(await readEpoch(conversationId), { conversationId, epoch: 1 });

  expectedPersistedEpoch = 1;
  log.length = 0;
  assert.equal(await __cryptoV2TestHooks.applyRevocationEpochs(context, [
    { conversation_id: conversationId, epoch: 1 }
  ]), false);
  assert.deepEqual(log, [], "replaying the current epoch must be idempotent");

  log.length = 0;
  failDirty = true;
  await assert.rejects(
    __cryptoV2TestHooks.applyRevocationEpochs(context, [
      { conversation_id: conversationId, epoch: 2 }
    ]),
    /simulated dirty-list persistence failure/
  );
  assert.equal((await readEpoch(conversationId)).epoch, 1,
    "a failed dirty-list update must leave the old epoch so the next sync retries");
  failDirty = false;
  log.length = 0;
  assert.equal(await __cryptoV2TestHooks.applyRevocationEpochs(context, [
    { conversation_id: conversationId, epoch: 2 }
  ]), true);
  assert.equal((await readEpoch(conversationId)).epoch, 2);
  assert.deepEqual(log.map(item => item[0]), ["invalidate", "dirty"]);

  expectedPersistedEpoch = 2;
  log.length = 0;
  failInvalidate = true;
  await assert.rejects(
    __cryptoV2TestHooks.applyRevocationEpochs(context, [
      { conversation_id: conversationId, epoch: 3 }
    ]),
    /simulated room-session invalidation failure/
  );
  assert.equal((await readEpoch(conversationId)).epoch, 2,
    "an invalidation failure must not persist the higher epoch");
  assert.deepEqual(log.map(item => item[0]), ["invalidate"]);
  failInvalidate = false;
  log.length = 0;
  assert.equal(await __cryptoV2TestHooks.applyRevocationEpochs(context, [
    { conversation_id: conversationId, epoch: 3 }
  ]), true);
  assert.equal((await readEpoch(conversationId)).epoch, 3);
  assert.deepEqual(log.map(item => item[0]), ["invalidate", "dirty"]);

  log.length = 0;
  await assert.rejects(
    __cryptoV2TestHooks.applyRevocationEpochs(context, [
      { conversation_id: conversationId, epoch: 3 },
      { conversation_id: secondConversationId, epoch: 0 }
    ]),
    error => error.code === "CRYPTO_REVOCATION_EPOCH_INVALID"
  );
  assert.deepEqual(log, [], "the complete epoch batch must validate before any room is invalidated");
  await assert.rejects(
    __cryptoV2TestHooks.applyRevocationEpochs(context, [
      { conversation_id: conversationId, epoch: 3 },
      { conversation_id: conversationId.toUpperCase(), epoch: 3 }
    ]),
    error => error.code === "CRYPTO_REVOCATION_EPOCH_INVALID"
  );
  assert.deepEqual(log, [], "UUID case variants must not bypass duplicate detection");

  await assert.rejects(
    __cryptoV2TestHooks.applyRevocationEpochs(context, [
      { conversation_id: conversationId, epoch: 1 }
    ]),
    error => error.code === "CRYPTO_REVOCATION_EPOCH_ROLLBACK"
  );
  assert.deepEqual(log, [], "a rollback must fail closed without mutating local crypto state");
});

test("one-message Megolm keys are advanced after AES-GCM history save and history survives a reload", async () => {
  await initFsKeyPruner(readFileSync(new URL("../public/pkg/securechat_fs_key_pruner_bg.wasm", import.meta.url)));
  await initAsync();

  const transport = new CryptoTransport();
  const alice = { userId: "@alice:securechat.invalid", deviceId: "ALICE_FS_PRUNE_0001" };
  const bob = { userId: "@bob:securechat.invalid", deviceId: "BOB_FS_PRUNE_0001" };
  const storeName = "securechat-fs-prune-" + Date.now();
  const storePassphrase = randomBytes(32).toString("base64url");
  const room = new RoomId("!88888888888848888888888888888888:securechat.invalid");
  const roomSettings = new RoomSettings();
  let aliceMachine = await OlmMachine.initialize(new UserId(alice.userId), new DeviceId(alice.deviceId));
  let bobMachine = await OlmMachine.initialize(
    new UserId(bob.userId), new DeviceId(bob.deviceId), storeName, storePassphrase
  );

  try {
    await transport.flush(aliceMachine);
    await transport.flush(bobMachine);
    await preparePair(transport, alice, bob);

    roomSettings.algorithm = EncryptionAlgorithm.MegolmV1AesSha2;
    roomSettings.onlyAllowTrustedDevices = true;
    roomSettings.sessionRotationPeriodMessages = 1;
    roomSettings.sessionRotationPeriodMs = 60 * 60 * 1000;
    await aliceMachine.setRoomSettings(room, roomSettings);

    await shareOneMessageSession(aliceMachine, transport, room, alice, bob);
    const body = "same-device encrypted history after key erasure";
    const encrypted = JSON.parse(await aliceMachine.encryptRoomEvent(
      room, "m.room.message", JSON.stringify({ msgtype: "m.text", body })
    ));
    assert.equal(readMegolmMessageIndex(encrypted.ciphertext), 0,
      "each new outgoing Megolm session must start at message index zero");

    const delivered = await transport.sync(bobMachine);
    assert.ok(delivered.length > 0, "recipient must receive the one-time room key over Olm");

    const timelineEvent = {
      type: "m.room.encrypted",
      event_id: "$fs-prune-message",
      sender: alice.userId,
      origin_server_ts: Date.now(),
      room_id: room.toString(),
      content: encrypted
    };
    const decryptSettings = new DecryptionSettings(TrustRequirement.Untrusted);
    try {
      const decrypted = await bobMachine.decryptRoomEvent(JSON.stringify(timelineEvent), room, decryptSettings);
      try {
        assert.equal(JSON.parse(decrypted.event).content.body, body);
      } finally {
        decrypted.free();
      }
    } finally {
      decryptSettings.free();
    }

    let context = {
      userId: "bob",
      matrixUserId: bob.userId,
      deviceId: bob.deviceId,
      storeName,
      storePassphrase,
      localHistoryCryptoKeyPromise: null,
      machine: bobMachine
    };
    const history = await __cryptoV2TestHooks.saveLocalHistoryMessage(
      context, room.toString(), alice.userId, alice.deviceId,
      encrypted, body, "inbound", Date.now() + 60 * 60 * 1000
    );
    assert.equal(history.pruningPending, true,
      "a durable prune-recovery marker must be written before key advancement");

    // Simulate a crash after the encrypted cache and pending marker have
    // committed but before the old inbound ratchet has advanced.
    bobMachine.close();
    bobMachine = await OlmMachine.initialize(
      new UserId(bob.userId), new DeviceId(bob.deviceId), storeName, storePassphrase
    );
    context = {
      userId: "bob",
      matrixUserId: bob.userId,
      deviceId: bob.deviceId,
      storeName,
      storePassphrase,
      localHistoryCryptoKeyPromise: null,
      machine: bobMachine
    };
    await __cryptoV2TestHooks.recoverPendingLocalHistoryPrunes(context);
    bobMachine = context.machine;

    const recoveredCache = await __cryptoV2TestHooks.loadLocalHistoryMessage(
      context, room.toString(), alice.userId, alice.deviceId, encrypted
    );
    assert.equal(recoveredCache.record.pruningPending, false,
      "startup recovery must only clear the pending marker after a persisted ratchet advance");

    const afterPruneSettings = new DecryptionSettings(TrustRequirement.Untrusted);
    try {
      await assert.rejects(
        () => bobMachine.decryptRoomEvent(JSON.stringify(timelineEvent), room, afterPruneSettings),
        "the original Megolm message must no longer decrypt after the inbound ratchet advances"
      );
    } finally {
      afterPruneSettings.free();
    }

    const cached = await __cryptoV2TestHooks.loadLocalHistoryMessage(
      context, room.toString(), alice.userId, alice.deviceId, encrypted
    );
    assert.equal(cached.body, body,
      "the AES-GCM local history cache must keep the original message readable");

    // Simulate a complete app reload: close the crypto machine, reopen the
    // same encrypted store, and derive a fresh non-extractable history key.
    bobMachine.close();
    bobMachine = await OlmMachine.initialize(
      new UserId(bob.userId), new DeviceId(bob.deviceId), storeName, storePassphrase
    );
    context = {
      userId: "bob",
      matrixUserId: bob.userId,
      deviceId: bob.deviceId,
      storeName,
      storePassphrase,
      localHistoryCryptoKeyPromise: null,
      machine: bobMachine
    };
    const reloaded = await __cryptoV2TestHooks.loadLocalHistoryMessage(
      context, room.toString(), alice.userId, alice.deviceId, encrypted
    );
    assert.equal(reloaded.body, body,
      "history must remain readable after reloading with only the device vault and encrypted cache");

    const afterReloadSettings = new DecryptionSettings(TrustRequirement.Untrusted);
    try {
      await assert.rejects(
        () => bobMachine.decryptRoomEvent(JSON.stringify(timelineEvent), room, afterReloadSettings),
        "reloading must not restore the erased Megolm key"
      );
    } finally {
      afterReloadSettings.free();
    }

    // The next message in the same conversation must use a completely new
    // one-message session and begin at index zero, even after the previous
    // outbound session has been invalidated.
    await aliceMachine.invalidateGroupSession(room);
    await shareOneMessageSession(aliceMachine, transport, room, alice, bob);
    const nextEncrypted = JSON.parse(await aliceMachine.encryptRoomEvent(
      room, "m.room.message", JSON.stringify({ msgtype: "m.text", body: "second one-time session" })
    ));
    assert.notEqual(nextEncrypted.session_id, encrypted.session_id,
      "every message must have an independent Megolm session ID");
    assert.equal(readMegolmMessageIndex(nextEncrypted.ciphertext), 0,
      "the next independent Megolm session must also start at index zero");
    const nextInbox = await transport.sync(bobMachine);
    assert.ok(nextInbox.length > 0, "the recipient must receive the next session key over Olm");
    const nextEvent = {
      ...timelineEvent,
      event_id: "$fs-prune-message-2",
      origin_server_ts: Date.now(),
      content: nextEncrypted
    };
    const nextSettings = new DecryptionSettings(TrustRequirement.Untrusted);
    try {
      const nextDecrypted = await bobMachine.decryptRoomEvent(JSON.stringify(nextEvent), room, nextSettings);
      try {
        assert.equal(JSON.parse(nextDecrypted.event).content.body, "second one-time session");
      } finally {
        nextDecrypted.free();
      }
    } finally {
      nextSettings.free();
    }
  } finally {
    roomSettings.free();
    room.free();
    try { aliceMachine.close(); } catch {}
    try { bobMachine.close(); } catch {}
  }
});

