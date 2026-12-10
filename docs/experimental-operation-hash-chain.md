# Experimental Megolm operation hash-chain prototype

This branch is intentionally isolated from PR #125. It adds a test-only protocol primitive and SQLite-backed tests; it does not wire the primitive into production routes or enable Crypto V2.

## Operation envelope

The signed operation uses a fixed-position canonical array containing protocol domain and server audience, chain ID and generation, monotonically increasing index and previous head hash, a 256-bit random nonce, operation type, conversation ID and current conversation epoch, Megolm session ID, and a session-key commitment.

The Ed25519 signature is verified before mutable chain state is read. The server then checks the next index and previous hash and advances the head with a single conditional SQL UPDATE (compare-and-set). Concurrent requests may read the same head, but only one can update it.

## Deliberate limitations and integration gates

1. This prototype advances a chain head only. It is not yet an atomic replacement for Megolm session registration plus message delivery. A successful head update must never be committed without its corresponding registration.
2. session_key_commitment is signed data, not proof that a Megolm key was freshly generated from the chain challenge. A rolled-back client could sign a new operation around an old Megolm key. Do not claim this prototype prevents key relabeling.
3. The prototype does not change Megolm ratchet persistence, message-index crash recovery, or backup rollback protection.
4. No migration is included and no D1 or Worker production state is touched.
5. Before integration, review D1 atomicity, chain initialization and recovery, device revocation, chain exhaustion, and browser/Desktop persistence.

The module is not imported by worker/index.js or worker/crypto-api.js. It is an experimental building block only.
