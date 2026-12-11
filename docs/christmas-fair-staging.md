# Christmas Fair staging verification

This guide is for the isolated Render staging service only.

- Web service: https://securechat-staging.onrender.com
- Browser test page: https://securechat-staging.onrender.com/staging-christmas-fair.html
- Workspace: SecureChat-Staging
- Database: securechat-staging-db (PostgreSQL)
- Branch: test/render-postgres-crypto-integration
- Auto-deploy: off; deploys are manual.
- The staging database and service are separate from the production Cloudflare Worker and D1 database.

## Important scope

The staging page exercises the campaign's registration attribution, five-referral threshold, 100-credit award, bonus-first spending, idempotent spending, and expiry accounting using a PostgreSQL staging implementation.

The spend buttons debit a test credit ledger. They do not upload a real SecureDrop file or perform a real paid download. This is not yet proof that the production Worker/D1 SecureDrop transfer path is fully integrated. Production PR #131 remains Draft and has not been merged or deployed.

Use only disposable staging accounts and test passwords. Do not reuse production credentials.

## Manual device test

1. Open the staging page on a browser or phone.
2. Register an inviter account with a unique user ID and a password of at least 12 characters. Leave the invitation-code field empty.
3. While logged in as the inviter, press **招待コードを発行** five times. Each code is single-use; copy each code to a separate note or device.
4. Register five different new accounts, each using a different invitation code. You can use separate browser profiles/devices, or log out and back into the inviter between registrations.
5. Log back into the inviter and press **状態を更新**. The referral count should be 5/5 and the Christmas bonus should show 100/100.
6. Spend 30 credits. The result should show christmasUsed: 30 and monthlyUsed: 0; the bonus should be 70 and monthly balance should remain 100.
7. Press **2027年1月1日 00:00として失効処理**. This simulates the exclusive expiry boundary (2027-01-01 00:00 JST) for the logged-in account without changing the server clock. The remaining 70 bonus credits should be cleared, while monthly balance remains 100.
8. Refresh the status and confirm the bonus balance remains zero.

## Campaign constants

- Start: 2026-12-11 00:00 JST (inclusive)
- End: 2027-01-01 00:00 JST (exclusive)
- Qualification: five distinct successful registrations attributed to the same inviter's one-time registration codes
- Reward: 100 Christmas credits, one award per inviter account
- Spend order: Christmas credits first, monthly credits second
- Expiry: unused Christmas balance only

## Test coverage

GitHub Actions workflow Render staging integration tests builds the browser WASM module and runs focused operation-chain, PostgreSQL adapter, SecureDrop, and campaign tests. The Render service's startup migration runner applies the PostgreSQL staging migrations before starting the web process.
