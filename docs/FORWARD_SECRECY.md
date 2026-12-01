# Forward secrecy and same-device message history

## Current design

When SecureChat V2 is enabled for a device, each outgoing message is encrypted with a fresh Megolm room session. The sender sets the session message-rotation limit to one message, checks that the encrypted event has message index 0, registers the session against the current revocation epoch, delivers the room key to trusted devices over Olm, sends the ciphertext, and invalidates the outbound room session.

After an incoming message has been authenticated and decrypted, SecureChat first writes its plaintext body to a separate device-local history cache. The cache is encrypted with AES-256-GCM. Its non-extractable Web Crypto key is derived with HKDF-SHA-256 from the random secret in the encrypted device vault, with the account and device identifiers bound into the derivation. The authenticated data binds the account, device, conversation, sender, sender device, encrypted-event digest, prune direction, and expiry.

Only after the encrypted cache record and its durable pending-prune marker have been committed does SecureChat close the Matrix crypto machine and use the pinned Matrix Rust SDK store API to advance the corresponding inbound Megolm session to message index 1. The helper reopens the same encrypted IndexedDB crypto store, verifies the session identifier and resulting ratchet index, persists the advanced session, closes the store, and allows the application to reopen the crypto machine. The sender invalidates its outbound session and also advances a same-device inbound copy if the SDK has stored one.

A pending-prune marker is retained until the ratchet advance has been verified. Startup, sending, and receiving retry pending advances before continuing. If the helper cannot load, the store cannot be reopened, or an inbound session cannot be advanced, the affected crypto operation fails closed rather than silently continuing with a reusable key.

## History behavior

The encrypted local history cache is scoped to the current browser/Electron profile and device vault. It is not uploaded to the server and is not transferred to a newly registered device. A message remains available on the same device after a page reload or application restart, including after its original Megolm message key has been advanced.

Local history follows the server's current one-hour message-retention period. Completed cache records are removed after their authenticated expiry; pending ratchet-recovery records are never removed until pruning has completed. The client does not evict still-live history merely to meet a fixed record-count target.

## Compatibility and security boundaries

- New SecureChat V2 messages use a one-message Megolm session and are eligible for immediate inbound ratchet advancement after the local history write succeeds.
- Older messages whose Megolm message index is greater than zero are still handled for compatibility, but their shared session is not advanced by this one-message path. They must not be described as having the new per-message forward-secrecy guarantee.
- Previously copied room keys, decrypted plaintext, screenshots, exports, or data held by an offline/revoked device cannot be remotely erased by this change.
- The encrypted local history cache preserves same-device readability, so compromise of an unlocked browser or desktop profile can expose locally available message history. This is a usability/security trade-off, not a way to make plaintext inaccessible to the active device.
- Olm Double Ratchet continues to protect device-to-device room-key delivery. This change does not by itself implement a post-quantum ML-KEM handshake or a continuous post-quantum ratchet.
- The application must keep V2 disabled in production until the Rust WASM build, browser/Desktop integration tests, cross-device tests, and real-device checks pass.

## Build and verification

The `fs-key-pruner-build.yml` workflow builds the helper against the pinned Matrix Rust SDK 0.19.1 crates for `wasm32-unknown-unknown`, runs the project build/tests, and checks the Web Worker bundle without deploying. The generated glue and WASM binary are committed to the respective application branch only after the validation steps succeed.

No production migration, feature-flag activation, merge, or deploy is part of this implementation branch.
