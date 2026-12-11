import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFile } from "node:fs/promises";

const start = Date.parse("2026-12-10T15:00:00.000Z");
const end = Date.parse("2026-12-31T15:00:00.000Z");

function fixture() {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys=ON");
  db.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY);
    CREATE TABLE registration_invites (
      id TEXT PRIMARY KEY,
      created_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      code_hash TEXT NOT NULL UNIQUE,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      used_at INTEGER
    );
    CREATE TABLE secure_drop_credit_accounts (
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      month_key TEXT NOT NULL,
      granted_credits INTEGER NOT NULL DEFAULT 100 CHECK (granted_credits=100),
      balance INTEGER NOT NULL DEFAULT 100 CHECK (balance BETWEEN 0 AND 100),
      updated_at INTEGER NOT NULL,
      PRIMARY KEY(user_id, month_key)
    );
    CREATE TABLE secure_drop_credit_ledger (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      month_key TEXT NOT NULL,
      delta INTEGER NOT NULL CHECK(delta<>0),
      reason TEXT NOT NULL,
      reference_id TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      UNIQUE(user_id, month_key, reason, reference_id)
    );
  `);
  return db;
}

test("Christmas Fair migration adds isolated, bounded campaign balances and unique referral records", async () => {
  const db = fixture();
  const migration = await readFile(new URL("../database/d1-migrations/0028_christmas_fair_2026.sql", import.meta.url), "utf8");
  db.exec(migration);
  const columns = db.prepare("PRAGMA table_info(secure_drop_credit_accounts)").all().map(row => row.name);
  for (const column of ["christmas_granted_credits", "christmas_balance", "christmas_expires_at", "christmas_awarded_at"]) {
    assert.ok(columns.includes(column), "missing " + column);
  }
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(row => row.name);
  assert.ok(tables.includes("christmas_referrals"));
  assert.ok(tables.includes("christmas_credit_ledger"));
  db.close();
});

test("five distinct successful registrations award exactly one 100-credit bonus to their inviter", async () => {
  const db = fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0028_christmas_fair_2026.sql", import.meta.url), "utf8"));
  db.prepare("INSERT INTO users(id) VALUES (?)").run("inviter");
  db.prepare("INSERT INTO secure_drop_credit_accounts(user_id,month_key,granted_credits,balance,updated_at) VALUES ('inviter','2026-12',100,100,?)").run(start);
  const addReferral = db.prepare("INSERT INTO christmas_referrals(invitee_user_id,inviter_user_id,registration_invite_id,registered_at) VALUES (?,?,?,?)");
  for (let i=1;i<=5;i++) {
    const invitee = "invitee" + i, inviteId = "invite" + i;
    db.prepare("INSERT INTO users(id) VALUES (?)").run(invitee);
    db.prepare("INSERT INTO registration_invites(id,created_by_user_id,code_hash,expires_at,created_at,used_at) VALUES (?,?,?,?,?,?)").run(inviteId,"inviter","hash"+i,end,start,start+i);
    addReferral.run(invitee,"inviter",inviteId,start+i);
  }
  const award = db.prepare(`
    UPDATE secure_drop_credit_accounts
       SET christmas_granted_credits=100, christmas_balance=100,
           christmas_expires_at=?, christmas_awarded_at=?, updated_at=?
     WHERE user_id=? AND christmas_granted_credits=0
       AND (SELECT COUNT(*) FROM christmas_referrals WHERE inviter_user_id=?)>=5
  `);
  assert.equal(award.run(end,start+5,start+5,"inviter","inviter").changes,1);
  assert.equal(award.run(end,start+6,start+6,"inviter","inviter").changes,0);
  const account = db.prepare("SELECT balance,christmas_balance,christmas_granted_credits FROM secure_drop_credit_accounts WHERE user_id='inviter'").get();
  assert.equal(account.balance,100,"monthly balance must remain unchanged");
  assert.equal(account.christmas_balance,100);
  assert.equal(account.christmas_granted_credits,100);
  assert.throws(() => addReferral.run("invitee1","inviter","another-invite",start+7));
  db.close();
});

test("Christmas bonus expires without touching the monthly balance", async () => {
  const db = fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0028_christmas_fair_2026.sql", import.meta.url), "utf8"));
  db.prepare("INSERT INTO users(id) VALUES ('u')").run();
  db.prepare("INSERT INTO secure_drop_credit_accounts(user_id,month_key,granted_credits,balance,updated_at,christmas_granted_credits,christmas_balance,christmas_expires_at) VALUES ('u','2026-12',100,63,?,100,42,?)").run(start,end);
  db.prepare("INSERT INTO christmas_credit_ledger(id,user_id,delta,reason,reference_id,created_at) SELECT 'expire:'||user_id||':'||month_key,user_id,-christmas_balance,'christmas_expire',month_key,? FROM secure_drop_credit_accounts WHERE christmas_balance>0 AND christmas_expires_at<=?").run(end,end);
  db.prepare("UPDATE secure_drop_credit_accounts SET christmas_balance=0,updated_at=? WHERE christmas_balance>0 AND christmas_expires_at<=?").run(end,end);
  const account = db.prepare("SELECT balance,christmas_balance FROM secure_drop_credit_accounts WHERE user_id='u'").get();
  assert.equal(account.balance,63);
  assert.equal(account.christmas_balance,0);
  assert.equal(db.prepare("SELECT delta FROM christmas_credit_ledger WHERE reason='christmas_expire'").get().delta,-42);
  db.close();
});

test("SecureDrop spends campaign credits first, keeps a separate ledger, and does not refund expired campaign value", async () => {
  const source = await readFile(new URL("../worker/secure-drop.js", import.meta.url), "utf8");
  assert.match(source, /christmas_balance=christmas_balance-MIN\(CASE WHEN christmas_expires_at>\?/);
  assert.match(source, /christmas_upload_debit/);
  assert.match(source, /christmas_download_debit/);
  assert.match(source, /const available = Number\(account\?\.balance \|\| 0\)/);
  assert.match(source, /const refreshedAvailable = Number\(refreshed\?\.balance \|\| 0\)/);
  assert.match(source, /christmas_refund/);
  assert.match(source, /christmas_balance=0, updated_at=\?/);
  assert.match(source, /christmasExpiresAt:/);
  const app = await readFile(new URL("../public/secure-drop-app.js", import.meta.url), "utf8");
  assert.match(app, /クリスマスフェア：新規ユーザーを/);
  assert.match(app, /限定残高/);
});
