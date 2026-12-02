# Forward-secrecy integration review

## Implementation status in branch `security/olm-device-ratchet-v2` (2026-11-23)

The repository now contains a first integrated v2 implementation behind a server-side feature flag:

- Pinned `@matrix-org/matrix-sdk-crypto-wasm@19.0.1` and an esbuild bundle pipeline for a self-hosted browser WASM asset.
- Device-scoped OlmMachine initialization and encrypted IndexedDB-backed SDK state, with a unique device ID per browser profile. Device ID creation is atomic across tabs. Web Locks grants one active v2 owner per account/browser profile; unsupported browsers and concurrent tabs fail closed rather than opening the same persistent ratchet store twice. Stateful SDK operations are serialized per device.
- Account-root-signed device authorization, server-side device registry, signed/one-time key upload and claim, and opaque to-device inbox/ack transport.
- Room-key sharing via the SDK with `OnlyTrustedDevices`, one-hour / 100-message session rotation configuration, and a Megolm-encrypted message envelope.
- Explicit `protocol_version` on stored messages, a bilateral account approval gate for conversation cutover, and a Worker-side prohibition on sending v1 messages once a conversation is v2.
- Existing v1 decryption path retained for stored v1 messages.
- On first use, the client pins an account-root signing key only for a authenticated contact whose invitation was explicitly approved by the recipient, removing the separate fingerprint-entry step for normal onboarding. Key changes still stop the connection and require out-of-band fingerprint verification. This relies on the server's contact assertion and does not protect against a malicious server forging that assertion or substituting the initial key.
- Device listing and revocation endpoints, with rate-limited crypto writes.

**Activation state (verified 2026-11-30):** the checked-in `wrangler.jsonc` sets `SECURECHAT_CRYPTO_V2_ENABLED="false"`; the production Worker was also verified with the flag disabled and 100% traffic on the deployed version. The V2 implementation remains a guarded candidate and is not active for normal users. Keep the `forward-secrecy` diagnostic Critical until independent review and multi-user/multi-device E2E gates pass.

**Known gap before any real-user activation:** device revocation now queues a per-conversation control event to each surviving registered device. On its next successful crypto sync, the client invalidates the affected Megolm outbound session and marks tracked device lists dirty so the next send can distribute a fresh key without the revoked device. This is asynchronous and still needs browser E2E proof for every surviving device, reliable event delivery/acknowledgement, concurrent send races, and recovery. Until that test passes, do not call device revocation immediate or complete. The integration also still needs independent protocol review, including the exact low-order/all-zero X25519 rejection path in the pinned vodozemac source.

This is an implementation candidate, not an announcement that SecureChat is production-approved for forward secrecy. Do not treat the checked-in feature flag as approval to claim production security; complete every release gate below first.


**Review date:** 2026-11-30  
**Production decision:** Keep the `forward-secrecy` diagnostic critical and the V2 feature flag disabled until release gates pass. The 2022 audit is not sufficient assurance for the current version, bindings, or SecureChat integration.

## Existing production path

The current browser client derives one AES-GCM conversation key from the long-lived account ECDH identity key and the conversation ID. That same account identity can be restored on another device through the encrypted account backup. Message encryption does not advance a per-message sending or receiving chain. This is not forward secrecy.

The existing v1 path must remain available to decrypt retained ciphertext. New protocol messages must use explicit versioned envelopes, and the application must not silently downgrade a v2 session to v1.

## Strongest candidate for an isolated integration spike: Matrix Rust crypto SDK

### vodozemac

The Matrix `vodozemac` project is a maintained Rust implementation of Olm (a Double Ratchet-based asynchronous 1:1 session protocol) and Megolm. The current docs.rs release is v0.11.2. Its session API supports outbound/inbound pre-key session establishment, ratcheted encrypt/decrypt, and serializable session state.

### Browser binding

`@matrix-org/matrix-sdk-crypto-wasm` supplies WebAssembly + JavaScript bindings for `matrix-sdk-crypto`, the no-network-I/O Matrix E2EE state machine (`OlmMachine`). Its documented browser initialization uses `initAsync`; `OlmMachine.initialize(userId, deviceId, storeName, storePassphrase)` supports an IndexedDB-backed encrypted store. The device ID is an explicit part of the crypto machine. The Rust SDK describes its crypto crate as production-ready and the project is Apache-2.0 licensed.

This is a materially better browser integration lead than a deprecated JavaScript port or a browser SDK whose own assurance statement says it has not been independently audited. It is not, however, a drop-in replacement for SecureChat's current custom message API.

### Adaptation work required

The WASM binding is a Matrix-client crypto state machine, not a generic SecureChat chat SDK. Its outgoing requests are Matrix-shaped (device key upload/query/claim, to-device messages, room messages, and related requests) and must be processed by the host. To adopt it, SecureChat would need a protocol adapter that maps those requests/responses to authenticated Worker endpoints and D1 relay storage. The application would also need a defined room/device model, participant-device fan-out, encrypted room-key distribution, event framing, replay handling, and lifecycle handling for device registration/revocation and prekey replenishment. The adapter and storage model are part of the security-critical trusted code and require independent review.

The package's IndexedDB store and local state need an explicit threat model. A same-origin XSS or malicious script can act as the logged-in user and may access state while the page is running; a passphrase-encrypted database does not make a compromised active origin safe. The existing account identity backup must not clone mutable live ratchet state across devices.

## Audit scope and limitations

Least Authority's final vodozemac audit is dated **30 March 2022**. It examined vodozemac revisions `7c11a501bc316a0bf92a5fe06fee8582aad24897` and verification revision `57d8d87a747653d6d7b7a53acb9a8d8f8de48285`.

Crucially, the report says:
- high-level application interactions (including Matrix) were out of scope;
- the cryptographic design of Olm and Megolm was out of scope and presumed to work as intended;
- Android/Java, Python, and JavaScript bindings were out of scope unless specifically included;
- the report listed unresolved items at the time, including memory swap/side-channel exposure (Issue I), MAC tag length (Issue J), and configurable skipped/message-key limits (Suggestion 8).

The current vodozemac changelog records additional post-audit changes; for example, v0.11.2 (2026-11-05) fixed malformed Ed25519 base64 decoding panics and enabled zeroization features in dependent RustCrypto crates. The v0.10.0 changelog (2026-04-13) also changes `Curve25519SecretKey.diffie_hellman()` to return an `Option`, making outbound session creation and session encryption fallible. These are useful maintenance signals, but they do not extend the 2022 audit scope to the current commit, the WASM wrapper, or SecureChat's custom adapter.

There is an additional protocol-specific review item: in a 2026-02-18 response to a public report, the Matrix security team confirmed that the then-current Olm 3DH path did not reject all-zero X25519 outputs. Matrix disputed the alleged confidentiality impact under its signed-device-key distribution model, but said it would add a defence-in-depth check. Since the v0.10.0 fallible-DH change followed that response, the spike must trace the fix to the exact release commit and add a negative test that rejects low-order/all-zero DH inputs; the changelog alone is not proof that every relevant 3DH code path rejects them.

Therefore, treat vodozemac / matrix-sdk-crypto-wasm as the preferred **candidate for a controlled integration spike**, not as independently cleared production crypto for this use. Obtain a current independent review of the exact pinned Rust crate, WASM bindings, configuration, storage adapter, and SecureChat transport integration before enabling it for users.

## Other candidates reviewed

| Candidate | Browser deployment | Maintenance / trust notes | Decision |
| --- | --- | --- | --- |
| `signalapp/libsignal` | TypeScript APIs over Rust implementations; a supported browser deployment for this application is not established by the public integration guidance. | Official Signal implementation, but the project explicitly says use outside Signal is unsupported. | Do not use without an explicitly supported browser/WASM target and integration support. |
| `signalapp/libsignal-protocol-javascript` | Browser-oriented historical JavaScript library. | The repository says it is no longer maintained and directs new applications to libsignal-client. | Reject. |
| `open-e2ee/signal-protocol-js` | Browser support and device-local state adapters are documented. | Its own assurance statement says it has no independent audit engagement. | Do not enable in production; not preferred over the Matrix Rust/WASM candidate. |

## Required release gates

1. Pin exact `vodozemac`, `matrix-sdk-crypto`, and `matrix-sdk-crypto-wasm` versions; audit transitive dependencies, licenses, build reproducibility, WASM memory handling, and supply-chain integrity.
2. Build a non-production browser spike proving device creation, encrypted IndexedDB persistence/restart, prekey upload/claim, Olm session establishment, Megolm room-key distribution, and custom Worker transport mapping. Confirm the state machine can be hosted without a Matrix homeserver and that all request/response semantics can be implemented correctly.
3. Obtain an independent security review of the exact crate versions, bindings, adapter, envelope format, storage boundary, and Worker/D1 changes. Explicitly address the scope gaps in the 2022 audit.
4. Add multi-device end-to-end tests with two users and at least two independent browser profiles/devices per user.
5. Verify first-message establishment, bidirectional DH ratchets, concurrent sends, out-of-order delivery, bounded skipped keys, duplicate/replay rejection, refresh/restart, device addition/removal/revocation, and prekey replenishment.
6. Demonstrate that captured old ciphertext cannot be decrypted from later ratchet state, and that a later message cannot be derived from a compromised old chain state after a successful uncompromised DH ratchet.
7. Verify retained v1 ciphertext still decrypts and no legacy ciphertext is rewritten. Use an explicit per-message protocol version and never silently downgrade.
8. Keep the production `forward-secrecy` diagnostic critical until all gates pass. Do not claim forward secrecy based only on an SDK demo or successful package initialization.

## Primary references

- [Signal Protocol: Double Ratchet specification](https://signal.org/docs/specifications/doubleratchet/)
- [vodozemac repository and current documentation](https://github.com/matrix-org/vodozemac)
- [vodozemac Rust session API](https://docs.rs/vodozemac/latest/vodozemac/olm/struct.Session.html)
- [Least Authority vodozemac audit report (30 March 2022)](https://matrix.org/media/Least%20Authority%20-%20Matrix%20vodozemac%20Final%20Audit%20Report.pdf)
- [matrix-sdk-crypto-wasm browser bindings](https://github.com/matrix-org/matrix-sdk-crypto-wasm)
- [OlmMachine API documentation](https://matrix-org.github.io/matrix-sdk-crypto-wasm/classes/OlmMachine.html)
- [vodozemac 0.11.2 changelog](https://github.com/matrix-org/vodozemac/blob/main/CHANGELOG.md)
- [Signal libsignal repository and support notice](https://github.com/signalapp/libsignal)
- [Deprecated browser JavaScript implementation notice](https://github.com/signalapp/libsignal-protocol-javascript)
- [OpenE2EE Signal Protocol SDK](https://github.com/open-e2ee/signal-protocol-js)
- [OpenE2EE assurance statement](https://github.com/open-e2ee/signal-protocol-js/blob/main/docs/ASSURANCE.md)

## 2026-12-01 pinned vodozemac source trace

The exact WASM release dependency was traced instead of relying only on its changelog:

- The `matrix-sdk-crypto-wasm` tag `v19.0.1` Cargo.lock resolves `vodozemac` to `0.11.2`.
- In vodozemac `0.11.2`, `src/types/curve25519.rs` implements `Curve25519SecretKey::diffie_hellman()` by calling `SharedSecret::was_contributory()` and returning `None` when the shared secret is all zero.
- `src/olm/shared_secret.rs` uses fallible DH (`?`) for all three operations in both `Shared3DHSecret::new()` and `RemoteShared3DHSecret::new()`. `src/olm/account/mod.rs` propagates a failed operation as `NonContributoryKey` in outbound and inbound Olm session creation.
- The ongoing Double Ratchet path also propagates the check: `src/olm/session/ratchet.rs` delegates ratchet DH to the same fallible method; `src/olm/session/root_key.rs` propagates `None` from the DH/KDF; and `src/olm/session/mod.rs` maps a failed ratchet advance to `DecryptionError::NonContributoryKey`.
- The pinned upstream source includes `triple_diffie_hellman_non_contributory_key`, which checks that a non-contributory (all-zero) public key makes both initiator and recipient 3DH construction fail.

**Finding:** the exact pinned vodozemac 0.11.2 source rejects all-zero/non-contributory X25519 DH results in initial Olm 3DH and the ongoing Olm Double Ratchet DH path. This is stronger evidence than the Worker-only defense-in-depth test. It is not a proof of full point validation or rejection of every mixed-torsion encoding that may produce a non-zero shared secret. Do not describe this as a full torsion-free check.

Upstream source references: [matrix-sdk-crypto-wasm v19.0.1 Cargo.lock](https://github.com/matrix-org/matrix-sdk-crypto-wasm/blob/v19.0.1/Cargo.lock), [vodozemac 0.11.2 Curve25519 DH](https://github.com/matrix-org/vodozemac/blob/0.11.2/src/types/curve25519.rs), [3DH shared-secret construction](https://github.com/matrix-org/vodozemac/blob/0.11.2/src/olm/shared_secret.rs), [Olm account session creation](https://github.com/matrix-org/vodozemac/blob/0.11.2/src/olm/account/mod.rs), [Double Ratchet DH](https://github.com/matrix-org/vodozemac/blob/0.11.2/src/olm/session/ratchet.rs), [Double Ratchet root-key KDF](https://github.com/matrix-org/vodozemac/blob/0.11.2/src/olm/session/root_key.rs), and [session receive path](https://github.com/matrix-org/vodozemac/blob/0.11.2/src/olm/session/mod.rs).

## 2026-12-01 security step 2: lifecycle and multi-device verification

The integration suite has been extended at the Matrix OlmMachine layer, while keeping the production feature flag disabled:

- Two independent sender devices can send concurrently to two independent recipient devices; both recipients must receive both room-key events and decrypt the messages when delivery/decryption order is reversed.
- The receiver is closed and reopened against the same encrypted IndexedDB store while the sender remains online; the existing inbound Olm ratchet must continue decrypting the next message.
- In a separate offline-recovery test, both peers are closed and reopened against the same encrypted IndexedDB stores after the sender queues an Olm room-key event. The recipient must recover the queued event and decrypt the associated room message after restart. Both defined Olm envelope forms (pre-key type 0 and normal type 1) are accepted; this verifies recovery, not reuse of the prior outbound session.
- Existing integration tests already cover initial Olm session establishment, two users with two devices each, one-Megolm-message-per-session rotation, delayed to-device delivery out of order, duplicate to-device delivery, and application-level Megolm replay rejection.
- Existing Worker tests cover the single-use Megolm session ledger, fail-closed status when that D1 ledger is missing, recipient revocation checks at inbox insertion, server-only revocation event creation, and acknowledgement input validation.

**Scope limitation:** these are SDK-level integration tests under Node with fake-indexeddb and an in-memory Matrix-style transport. They are not real-browser tests against the production Worker and D1 database. They do not yet prove browser-tab locking, actual Cloudflare D1 transaction behavior under concurrent requests, full end-to-end device revocation while a device is offline, one-time-prekey replenishment after depletion, or V1 retained-ciphertext decryption during a real V1-to-V2 conversation transition. Those items remain release blockers.

The exact matrix-sdk-crypto-wasm@19.0.1 Cargo.lock and vodozemac 0.11.2 source have now been traced: all-zero/non-contributory DH outputs are rejected in initial 3DH and the ongoing Double Ratchet. This is not a full point/torsion-free validation and does not prove rejection of every mixed-torsion input. A direct adversarial negative test against the compiled pinned WASM artifact, plus independent review of the exact WASM artifact, adapter, persistence, Worker transport, and D1 schema, remains outstanding.

**Decision:** keep SECURECHAT_CRYPTO_V2_ENABLED=false, keep the forward-secrecy diagnostic critical, and do not enable V2 or claim production forward secrecy until the remaining release blockers are verified.

## 2026-12-01 security step 1: X25519 all-zero shared-secret rejection

A defense-in-depth check has been added to the Worker device-authorization path:

- Before accepting an account-root-authorized device key, the Worker imports the Curve25519 public key as X25519 and derives a throwaway shared secret with a freshly generated ephemeral private key.
- The registration is rejected if the key is malformed, X25519 is unsupported, derivation fails, or the derived 32-byte secret is all zero.
- The check is fail-closed and runs only on device authorization/registration; it does not alter V1 message encryption or existing stored messages.
- Automated tests cover the all-zero encoding, the low-order u=1 encoding, the known low-order `e0eb...` vector, a valid RFC 7748 basepoint, base64url encoding, malformed values, the exact SDK version pin, and the production V2-disabled setting.

**Important limitation:** this is an all-zero shared-secret defense, not a full torsion-free-point validator. It does not establish that the pinned `matrix-sdk-crypto-wasm@19.0.1` / vodozemac path rejects every low-order or mixed-torsion input. That still requires source-level tracing and a direct negative test against the exact pinned SDK build. The check must pass CI and Cloudflare Workers runtime validation before it is considered complete. V2 remains disabled until all review gates pass.


## 2026-12-01 security step 3: device-revocation lifecycle verification

Step 3 adds a controlled SDK-level revocation scenario and Worker API regression checks while keeping production V2 disabled:

- The SDK integration test creates one sender and two independent recipient devices. The second recipient is deliberately offline while its initial room-key event is pending.
- The test models the Worker revocation effects by removing the revoked device from the public-device registry and clearing its queued inbox, then applies the same client cryptographic response used by `syncCryptoV2`: invalidate the affected outbound Megolm session, mark tracked device lists dirty, and refresh the peer's device list.
- The sender must create a different Megolm session for the next message. The surviving recipient receives the new Olm-encrypted room key and decrypts the new message. The revoked offline device receives no key and cannot decrypt that new message.
- Worker API tests verify that a revoked device cannot resume inbox sync, that its pending inbox and one-time keys are deleted by the revocation handler, that surviving-device notifications are queued, and that the old device ID cannot upload replacement keys.

**Scope limitation:** the SDK test is a deterministic Node/fake-indexeddb/in-memory-transport integration test, not a real-browser test against Cloudflare D1. The Worker regression checks exercise route guards and SQL-shape contracts, not a live production D1 transaction. The test manually applies the same invalidation operations as the client revocation-event handler; it does not prove the full browser notification → event acknowledgement path or concurrent production send/revoke races. Offline-device rejection is tested at the Worker route boundary. These remain required before V2 activation.

**Decision:** keep `SECURECHAT_CRYPTO_V2_ENABLED=false`; no production crypto behavior, D1 schema, or V1 message path is changed by this step. Do not claim device revocation or production forward secrecy is fully verified until real-browser/real-D1 E2E and independent review pass.


## Revocation epoch enforcement (implementation branch)

The V2 transport now uses state-based, conversation-scoped revocation epochs rather than fan-out revocation inbox events.

- `crypto_conversation_epochs` stores the current monotonic epoch for each conversation.
- `crypto_megolm_sessions` is a temporary registration ledger. A client must register a Megolm session ID before distributing its Olm-encrypted room key. The registration expires after the to-device TTL, is deleted after the first accepted message, and is cleared for affected conversations during device revocation.
- Device revocation, OTK/inbox cleanup, epoch advancement, and temporary session cleanup execute in one D1 batch. A send/key delivery therefore commits either before revocation or is rejected after it.
- Room-key and Olm-session to-device events remain queued until recipient ACK, with a bounded queue of 500 events per device and 2,000 per account. Overflow fails closed with HTTP 429; revocation deletes the target device's pending inbox.
- Revocation epoch state is returned on every crypto sync. Web/Desktop persist the last-seen epoch, invalidate local outbound Megolm sessions on change, and fail closed on epoch rollback.
- Pending room-key request metadata is persisted in IndexedDB. Startup recovery re-registers recoverable pending sessions and discards unregistered orphan requests rather than sending them without epoch metadata.
- Additional devices remain pending until approved by an existing approved device. The first device is the recovery bootstrap and must still present the account identity-signing-key authorization signature.
- V2 conversation APIs explicitly reject group conversations; group membership invalidation is covered by the conversation epoch state.

The temporary registration ledger is bounded by expiry and cleanup. The pre-existing `crypto_used_megolm_sessions` replay ledger remains a separate durable replay-prevention record and is not replaced by the temporary session registry.

This branch has not been deployed. The D1 migrations `0023_crypto_revocation_epochs.sql` and `0024_crypto_device_approval.sql` must be reviewed and applied before any V2 rollout. Historical messages already decrypted or keys already copied by a revoked device cannot be remotely erased.


### Device-ID impersonation protection

The account session and `X-SecureChat-Device` header are not sufficient device authentication. Each device now derives a 256-bit token from its encrypted device-vault secret, signs the token challenge with its own Matrix Ed25519 device key (`OlmMachine.sign`), and registers it against its device ID. D1 stores only the SHA-256 token hash. All device-scoped operations require both the account session and the matching `X-SecureChat-Device-Token`; the token is also required in sender/recipient device eligibility checks.

Existing devices bootstrap their token by proving possession of the corresponding Ed25519 private key. A session holder that merely changes the device-ID header cannot impersonate another active device or ACK that device's inbox. New devices register their token during signed key upload and remain approval-pending until approved by an already authenticated approved device. The first device remains a recovery bootstrap, protected by the account identity-key authorization signature.

Migration `0025_crypto_device_auth_tokens.sql` adds the server-side hash column and a unique partial index. The token is derived from the existing encrypted vault secret, so no new plaintext secret is stored in local storage; the token is sent only in an HTTPS request header.

### Additional race, recovery, and bounded-state hardening

- Session registration now requires the exact `expected_epoch` returned by the immediately preceding crypto sync. The Worker conditionally inserts only if that epoch is still current. This closes the sync → concurrent revoke → stale session registration window; key delivery and message insertion independently re-check the registered session against current state.
- When registration, key delivery, or message insertion rejects a stale/reused session, Web/Desktop discard the associated pending Olm room-key requests, remove their local metadata, invalidate the local Megolm session, and mark tracked devices dirty. They do not keep retrying the same stale request.
- Pending Megolm registrations are cleaned up on registration and sync, expire after the to-device retention window, and are capped at 100 per sender device. Encrypted inbox entries remain ACK-driven but bounded at 500/device and 2,000/account.
- Sync ACK now includes only inbox IDs whose event structure and any legacy revocation control payload passed validation and whose processing completed. Invalid/unconsumed records are not ACKed.
- Device recovery bootstrap selection is performed inside the device INSERT, rather than a separate COUNT then INSERT, so simultaneous first-device registrations cannot both win the bootstrap check. If no approved device remains, bootstrap additionally requires a password-authenticated session created within the last 15 minutes and an account-identity-key authorization signature. A stale account cookie alone cannot restore approval. Once an approved device exists, additional devices remain pending until explicit approval.
- Each revocation batch carries a unique operation token in addition to its timestamp. This prevents duplicate revoke requests in the same millisecond from both advancing the epoch or repeating cleanup.
- Migration 0026 writes a single schema-version marker only after all epoch, device-approval, device-token, and revocation-token schema changes are applied. The Worker refuses every V2 crypto route unless that marker is at least version 26, and health reports V2 storage as ready only when the marker exists.
- The Web settings device-list reader opens the current IndexedDB version instead of requesting version 1, which would raise `VersionError` after the crypto vault has upgraded.
- SQLite-backed tests now exercise the SQL for sync/revoke/register races, concurrent key-delivery/revoke and send/revoke orderings, duplicate same-millisecond revocations, expired registration cleanup and caps, and device recovery/approval.
- SDK integration tests redeliver the exact same Olm inbox event IDs and ciphertext after closing and reopening the recipient OlmMachine against the same encrypted IndexedDB store, modeling an ACK failure followed by restart.

These remain test-environment verifications. Cloudflare D1's actual concurrency behavior and real Web/Desktop browser runs are still rollout gates; no production migrations or deployment have been performed.


## 2026-12-02 server-side forward-secrecy steps 1 and 2

The server-side session and PreKey paths have received additional race and replay hardening in the stacked implementation branch:

- Megolm session registration rejects a session ID already registered for another conversation by the same sender device, and rejects IDs already present in the durable used-session ledger. The existing sender/device/session primary key in the used ledger remains the durable single-use backstop.
- Message insertion continues to use one D1 batch for the used-session ledger, encrypted message row, and temporary-registration cleanup. A concurrent send using the same session can therefore commit at most once.
- One-Time PreKey consumption is an atomic UPDATE ... RETURNING operation. The update itself re-checks that the target device is still approved, active, and has a registered device-auth token; a preceding eligibility read is not treated as sufficient authorization.
- Fallback PreKeys remain reusable by design until replaced, but their claim update has the same in-statement active-device check.
- OTK and fallback-key uploads are conditional on the uploading device still being active and holding the same device-auth token. Fallback replacement and OTK insertion are guarded inside their D1 batch, and the endpoint re-reads device status after the batch before reporting success.
- SQLite-backed regression tests cover concurrent duplicate Megolm sends, cross-conversation and post-send session-ID reuse, concurrent PreKey claims from separate approved devices, fallback behavior, key-count reporting/replacement, and revocation between eligibility read and key upload/claim.

**Verification boundary:** these new tests execute the actual SQL through Node's SQLite adapter, not against a live Cloudflare D1 database. The Worker test workflow and real D1 concurrency behavior must still pass before rollout. This work does not change V1 encryption/decryption, apply production migrations, deploy the Worker, or enable SECURECHAT_CRYPTO_V2_ENABLED. The forward-secrecy diagnostic remains critical until the complete release gates and independent review pass.


## 2026-12-02 client-side forward-secrecy steps 4 and 5

### Step 4 — revocation epoch application and offline-device behavior
- Revocation epoch payloads are validated as a complete batch before any local session is invalidated. Conversation IDs must be canonical UUIDs, epochs must be positive safe integers, and duplicate conversation entries are rejected.
- For each increased or first-seen epoch, the client invalidates that conversation's outbound Megolm session under the per-room lock and marks tracked device lists dirty.
- The new epoch is persisted only after invalidation and dirty marking both succeed. If dirty marking fails, the previous epoch remains stored so the next sync retries rather than silently considering revocation complete.
- The ACK remains after epoch application, control-event handling, and Olm sync consumption. A failure before completion leaves the inbox unacknowledged for retry.
- Runtime integration coverage exercises monotonic updates, idempotent replay, rollback rejection, all-payload validation before mutation, and retry after a simulated dirty-list failure.

### Step 5 — recovery and identity-root continuity
- Password-encrypted identity-backup restoration now derives the public points from the restored ECDH and ECDSA private JWKs and compares them byte-for-byte with the account public roots before accepting the backup. A validly encrypted but mismatched key pair is rejected.
- Root-key rotation's final D1 update now compare-and-swaps the complete prior identity snapshot: previous signing root, previous ECDH root, key version, and backup mode/version. Concurrent writers using the same signing root cannot overwrite a newer ECDH root or backup. The key version advances monotonically even for older nullable rows.
- Tests cover backup round-trip, private/public-key mismatch, wrong password, ciphertext tampering, chained root-transition signatures, out-of-band peer fingerprint confirmation, recovery gating, and the actual SQLite compare-and-swap statement rejecting a stale second writer.

**Verification boundary:** these tests do not replace Cloudflare D1 concurrency tests, actual browser/Desktop recovery flows, or independent cryptographic review. No production migration, V2 activation, or production deployment is included in these steps.


## 2026-12-02 server-side forward-secrecy steps 4 and 5

### Step 4 — revocation propagation and offline recovery

- The sync endpoint returns the current monotonically increasing epoch for every conversation in which the authenticated device's account is a member. The client persists each epoch in its encrypted local vault and invalidates the affected outbound Megolm session before processing queued events or ACKing them.
- A returning device does not depend on a retained revocation fan-out event: it reads the current epoch directly from D1. SQLite tests cover both a device returning after three days and a surviving device syncing immediately after a peer device is revoked.
- Revoked devices are rejected by the device-authenticated sync route. Revocation atomically removes their queued Olm room-key material and PreKeys, and advances epochs for all conversations belonging to the affected account.
- Cross-tab notifications trigger a fresh authoritative sync; server-side epoch checks remain the enforcement layer if a tab or device misses a notification.

### Step 5 — device loss, identity recovery, and root-key changes

- Portable identity backups now include the account's peer signing-key pins and verified-pin state inside the existing password-derived AES-GCM envelope. Verified state is encoded as peer IDs referencing the pinned key, reducing duplicate key material.
- Restoring on a replacement device verifies the backup's public keys against the server's signed identity, verifies possession of the matching signing private key, restores peer trust pins, and persists them in the local identity record.
- If a local pin differs from the backup pin, the local pin is retained but its verified status is dropped unless it still matches. This fails closed and requires a new out-of-band fingerprint confirmation; trust is never silently upgraded.
- When the restored local trust state is newer than the server backup, the client re-encrypts and refreshes the backup using the same account root keys. It does not generate or rotate a new root merely to refresh trust metadata.
- Backup trust metadata is bounded. Invalid keys, malformed pin maps, or oversized backups fail explicitly rather than truncating the contact trust set.
- Root-key transitions remain signed by the previous root and the Worker update uses compare-and-swap against the full prior identity/backup snapshot. Peers stop automatic key exchange on any signing-key change until the new fingerprint is independently confirmed, even if the transition signature verifies.

**Verification boundary:** SQLite and source-level tests cover the revocation and recovery flows, but do not replace live Cloudflare D1 concurrency testing, browser/Desktop recovery E2E, or independent cryptographic review. V2 remains disabled in production; no production migration or deployment is part of these steps.
