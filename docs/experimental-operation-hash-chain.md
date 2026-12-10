# Experimental Megolm operation hash-chain prototype

This branch is isolated from PR #125 and is intended for Render-only staging. The existing Worker crypto API remains the source of truth for the /api/crypto/* HTTP contract. Node.js mounts the same handleCryptoApi handler through a PostgreSQL-backed D1 adapter; the chain endpoints are an additive staging capability advertised by the staging status response. A production Worker that does not advertise this capability continues to use the existing session-registration route.

## Operation envelope

The signed operation uses a fixed-position canonical array containing protocol domain and server audience, chain ID and generation, monotonically increasing index and previous head hash, a 256-bit random nonce, operation type, conversation ID and current conversation epoch, Megolm session ID, and a commitment field.

The device Ed25519 signature is verified against the authenticated device's registered signing key. The server checks the next index and previous hash and advances the head with a conditional SQL compare-and-set. On PostgreSQL, chain advancement, operation-event persistence, permanent Megolm session-ID tombstoning, and active session registration run inside one transaction. A failed registration rolls back the chain head as well.

The staging client computes the current session_key_commitment field as SHA-256 of the exact encrypted-event JSON envelope. The message endpoint verifies both this envelope digest and the accepted operation hash before handing the request to the unchanged Worker message handler. This binds the accepted operation to the exact envelope sent by that client.

## Security limits

1. **This does not prove fresh Megolm key generation.** Despite the historical field name session_key_commitment, the staging value is an encrypted-envelope digest, not a commitment to the secret Megolm key. A malicious or rolled-back client could potentially reuse an old Megolm secret while creating a new envelope/session ID and signing a new operation. Do not claim that the chain mathematically prevents this.
2. The chain prevents accepted operation replay and enforces sequential signed operations per device chain. The permanent session-ID tombstone separately rejects reuse of a previously registered session ID.
3. The chain does not change Megolm ratchet persistence, message-index crash recovery, or encrypted backup rollback protection.
4. The chain protocol is an additive staging extension. Worker production routes and production D1 remain untouched; clients use the extension only when the server advertises operationChainRequired.
5. Before any production consideration, independently review the signature construction, device-key binding, chain recovery/revocation/exhaustion, browser/Desktop persistence, and the unresolved secret-key freshness problem.

## Render staging

- Branch: test/render-postgres-crypto-integration
- Render workspace: SecureChat-Staging
- PostgreSQL schema: database/migrations/002_crypto_v2_staging.sql
- D1 compatibility adapter: server/postgres-d1-adapter.js
- The adapter preserves D1 first/all/run/batch semantics and runs batch statements transactionally.
- The Render app uses the Worker handleCryptoApi handler and only adds the operation-chain registration and envelope-binding gate.
- No production Worker deploy, production D1 migration, or Crypto V2 flag change is part of this branch.
