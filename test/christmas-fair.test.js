import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFile } from "node:fs/promises";
import { consumeSecureDropDownload, refundCredits, secureDropDownloadTotal, secureDropMonthKey } from "../worker/secure-drop.js";
import { createChristmasCampaignRegistrationStatements } from "../worker/christmas-campaign.js";

const start = Date.parse("2026-12-10T15:00:00.000Z");
const end = Date.parse("2026-12-31T15:00:00.000Z"); // credit expiry: 2027-01-01 00:00 JST
const registrationEnd = Date.parse("2026-12-26T15:00:00.000Z"); // registration deadline: 2026-12-26 23:59 JST, exclusive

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
    CREATE TABLE secure_drop_transfers (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      recipient_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      month_key TEXT NOT NULL,
      download_count INTEGER NOT NULL DEFAULT 0 CHECK (download_count BETWEEN 0 AND 3),
      paid_download_count INTEGER NOT NULL DEFAULT 0 CHECK (paid_download_count >= 0),
      status TEXT NOT NULL DEFAULT 'ready',
      expires_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL DEFAULT 0
    );
  `);
  return db;
}

test("Christmas Fair migration adds isolated, bounded campaign balances and unique referral records", async () => {
  const db = fixture();
  const migration = await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql", import.meta.url), "utf8");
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
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql", import.meta.url), "utf8"));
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
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql", import.meta.url), "utf8"));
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


class SQLiteD1Statement {
  constructor(db, sql) { this.db=db; this.sql=sql; this.values=[]; }
  bind(...values) { this.values=values; return this; }
  async first() { return this.db.sqlite.prepare(this.sql).get(...this.values) ?? null; }
  async all() { return { results: this.db.sqlite.prepare(this.sql).all(...this.values) }; }
  async run() {
    const statement=this.db.sqlite.prepare(this.sql);
    if (this.sql.toUpperCase().includes("RETURNING")) {
      const rows=statement.all(...this.values);
      const changes=Number(this.db.sqlite.prepare("SELECT changes() AS value").get().value || 0);
      return { results:rows, meta:{changes} };
    }
    const result=statement.run(...this.values);
    return { results:[], meta:{changes:Number(result.changes || 0)} };
  }
}

class SQLiteD1 {
  constructor(sqlite) { this.sqlite=sqlite; this.tail=Promise.resolve(); }
  prepare(sql) { return new SQLiteD1Statement(this,sql); }
  batch(statements) {
    const execute=()=>{
      this.sqlite.exec("BEGIN IMMEDIATE");
      try {
        const results=statements.map(statement=>{
          const query=this.sqlite.prepare(statement.sql);
          if (statement.sql.toUpperCase().includes("RETURNING")) {
            const rows=query.all(...statement.values);
            const changes=Number(this.sqlite.prepare("SELECT changes() AS value").get().value || 0);
            return { results:rows, meta:{changes} };
          }
          const result=query.run(...statement.values);
          return { results:[], meta:{changes:Number(result.changes || 0)} };
        });
        this.sqlite.exec("COMMIT");
        return results;
      } catch(error) {
        this.sqlite.exec("ROLLBACK");
        throw error;
      }
    };
    const pending=this.tail.then(execute,execute);
    this.tail=pending.catch(()=>{});
    return pending;
  }
}

function seedDownload(db, options={}) {
  const now=options.now ?? start+100;
  const bonus=options.bonus ?? 1;
  const monthly=options.monthly ?? 2;
  const expires=options.expires ?? end;
  const downloadCount=options.downloadCount ?? 3;
  const paidCount=options.paidCount ?? 0;
  db.prepare("INSERT INTO users(id) VALUES ('sender'),('recipient')").run();
  db.prepare(
    "INSERT INTO secure_drop_credit_accounts (user_id,month_key,granted_credits,balance,updated_at,christmas_granted_credits,christmas_balance,christmas_expires_at,christmas_awarded_at) VALUES ('recipient','2026-12',100,?,?,100,?,?,?)"
  ).run(monthly,now,bonus,expires,start);
  db.prepare(
    "INSERT INTO secure_drop_transfers (id,user_id,recipient_user_id,month_key,download_count,paid_download_count,status,expires_at,updated_at) VALUES ('transfer-1','sender','recipient','2026-12',?,?,'ready',?,?)"
  ).run(downloadCount,paidCount,end+1000,now);
}

test("D1 download request IDs prevent duplicate and concurrent credit consumption", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql", import.meta.url),"utf8"));
  seedDownload(db);
  const env={DB:new SQLiteD1(db)};
  const operation={requestId:"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",transferId:"transfer-1",userId:"recipient",month:"2026-12",credits:3,now:start+200};
  const firstResult=await consumeSecureDropDownload(env,operation);
  assert.equal(firstResult.ok,true);
  assert.equal(firstResult.replayed,false);
  let account=db.prepare("SELECT balance,christmas_balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get();
  let transfer=db.prepare("SELECT download_count,paid_download_count FROM secure_drop_transfers WHERE id='transfer-1'").get();
  assert.equal(account.balance,0);
  assert.equal(account.christmas_balance,0);
  assert.equal(transfer.download_count,3); // free count capped at the limit
  assert.equal(transfer.paid_download_count,1);
  assert.equal(db.prepare("SELECT delta FROM christmas_credit_ledger WHERE reason='christmas_download_debit'").get().delta,-1);
  assert.equal(db.prepare("SELECT delta FROM secure_drop_credit_ledger WHERE reason='download_debit'").get().delta,-2);

  const replay=await consumeSecureDropDownload(env,operation);
  assert.equal(replay.ok,true);
  assert.equal(replay.replayed,true);
  const exhausted=await consumeSecureDropDownload(env,operation);
  assert.equal(exhausted.ok,false);
  assert.equal(exhausted.retryLimit,true);
  account=db.prepare("SELECT balance,christmas_balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get();
  transfer=db.prepare("SELECT download_count,paid_download_count FROM secure_drop_transfers WHERE id='transfer-1'").get();
  assert.equal(account.balance,0);
  assert.equal(account.christmas_balance,0);
  assert.equal(transfer.download_count,3); // free count capped at the limit
  assert.equal(transfer.paid_download_count,1);

  const collision=await consumeSecureDropDownload(env,{...operation,transferId:"another-transfer"});
  assert.equal(collision.ok,false);
  assert.equal(collision.conflict,true);
  db.close();
});

test("concurrent retries with one request ID commit at most one paid download", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql", import.meta.url),"utf8"));
  seedDownload(db,{bonus:0,monthly:3});
  const env={DB:new SQLiteD1(db)};
  const operation={requestId:"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",transferId:"transfer-1",userId:"recipient",month:"2026-12",credits:3,now:start+300};
  const results=await Promise.all([
    consumeSecureDropDownload(env,operation),
    consumeSecureDropDownload(env,operation)
  ]);
  assert.ok(results.every(result=>result.ok));
  assert.equal(results.filter(result=>result.replayed===false).length,1);
  assert.equal(db.prepare("SELECT balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get().balance,0);
  assert.equal(db.prepare("SELECT download_count FROM secure_drop_transfers WHERE id='transfer-1'").get().download_count,3);
  db.close();
});

test("concurrent distinct downloads cannot overspend the same credit balance", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql", import.meta.url),"utf8"));
  seedDownload(db,{bonus:0,monthly:3});
  const env={DB:new SQLiteD1(db)};
  const base={transferId:"transfer-1",userId:"recipient",month:"2026-12",credits:3,now:start+400};
  const results=await Promise.all([
    consumeSecureDropDownload(env,{...base,requestId:"cccccccc-cccc-4ccc-8ccc-cccccccccccc"}),
    consumeSecureDropDownload(env,{...base,requestId:"dddddddd-dddd-4ddd-8ddd-dddddddddddd"})
  ]);
  assert.equal(results.filter(result=>result.ok).length,1);
  assert.equal(results.filter(result=>!result.ok).length,1);
  assert.equal(db.prepare("SELECT balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get().balance,0);
  assert.equal(db.prepare("SELECT download_count FROM secure_drop_transfers WHERE id='transfer-1'").get().download_count,3);
  db.close();
});

test("expired Christmas credits are excluded from paid-download affordability", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql", import.meta.url),"utf8"));
  const now=start+500;
  seedDownload(db,{bonus:9,monthly:3,expires:now-1,now});
  const env={DB:new SQLiteD1(db)};
  const result=await consumeSecureDropDownload(env,{
    requestId:"eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",transferId:"transfer-1",
    userId:"recipient",month:"2026-12",credits:3,now
  });
  assert.equal(result.ok,true);
  const account=db.prepare("SELECT balance,christmas_balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get();
  assert.equal(account.balance,0);
  assert.equal(account.christmas_balance,9);
  db.close();
});

test("an unaffordable paid download leaves the count and both balances unchanged", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql", import.meta.url),"utf8"));
  seedDownload(db,{bonus:0,monthly:2});
  const env={DB:new SQLiteD1(db)};
  const result=await consumeSecureDropDownload(env,{
    requestId:"ffffffff-ffff-4fff-8fff-ffffffffffff",transferId:"transfer-1",
    userId:"recipient",month:"2026-12",credits:3,now:start+600
  });
  assert.equal(result.ok,false);
  assert.equal(db.prepare("SELECT balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get().balance,2);
  assert.equal(db.prepare("SELECT download_count FROM secure_drop_transfers WHERE id='transfer-1'").get().download_count,3);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM secure_drop_download_requests").get().count,0);
  db.close();
});

test("upload refunds are idempotent across the monthly and Christmas ledgers", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql", import.meta.url),"utf8"));
  const now=start+700;
  seedDownload(db,{bonus:8,monthly:9,now});
  const month=secureDropMonthKey(now);
  db.prepare("INSERT INTO christmas_credit_ledger(id,user_id,delta,reason,reference_id,created_at) VALUES ('upload:refund-test','recipient',-2,'christmas_upload_debit','refund-test',?)").run(now);
  db.prepare("INSERT INTO secure_drop_credit_ledger(id,user_id,month_key,delta,reason,reference_id,created_at) VALUES ('debit:refund-test','recipient',?,-1,'upload_debit','refund-test',?)").run(month,now);
  const env={DB:new SQLiteD1(db)};
  await refundCredits(env,"recipient",month,3,"refund-test",now);
  await refundCredits(env,"recipient",month,3,"refund-test",now);
  const account=db.prepare("SELECT balance,christmas_balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get();
  assert.equal(account.balance,10);
  assert.equal(account.christmas_balance,10);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM christmas_credit_ledger WHERE reason='christmas_refund'").get().count,1);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM secure_drop_credit_ledger WHERE reason='upload_refund'").get().count,1);
  db.close();
});

test("registration route delegates campaign qualification to the SQL-tested helper", async () => {
  const source=await readFile(new URL("../worker/index.js",import.meta.url),"utf8");
  const helper=await readFile(new URL("../worker/christmas-campaign.js",import.meta.url),"utf8");
  const routeStart=source.indexOf('if (path === "/api/auth/register" && method === "POST")');
  const routeEnd=source.indexOf('if (path === "/api/auth/login" && method === "POST")',routeStart);
  const route=source.slice(routeStart,routeEnd);
  assert.match(route,/createChristmasCampaignRegistrationStatements/);
  assert.match(helper,/created_at>=\? AND created_at<\?/);
  assert.match(helper,/CHRISTMAS_CAMPAIGN_START/);
  assert.match(helper,/CHRISTMAS_REGISTRATION_END = Date\.parse\("2026-12-26T15:00:00\.000Z"\)/);
  assert.match(helper,/CHRISTMAS_CREDIT_EXPIRES_AT = Date\.parse\("2026-12-31T15:00:00\.000Z"\)/);
  assert.match(helper,/christmas_referrals/);
});


async function applyCampaignRegistration(db, { inviteId, inviterId, inviteHash, inviteCreatedAt, inviteeId, now }) {
  db.prepare(
    "INSERT INTO registration_invites(id,created_by_user_id,code_hash,expires_at,created_at,used_at) VALUES (?,?,?,?,?,NULL)"
  ).run(inviteId, inviterId, inviteHash, end + 60_000, inviteCreatedAt);
  const env={DB:new SQLiteD1(db)};
  const claim=String(now)+"000001";
  return env.DB.batch([
    env.DB.prepare(
      "UPDATE registration_invites SET used_at=? WHERE code_hash=? AND used_at IS NULL AND expires_at>? RETURNING id"
    ).bind(claim, inviteHash, now),
    env.DB.prepare(
      "INSERT INTO users(id) SELECT ? WHERE EXISTS (SELECT 1 FROM registration_invites WHERE code_hash=? AND used_at=? AND expires_at>?)"
    ).bind(inviteeId, inviteHash, claim, now),
    ...createChristmasCampaignRegistrationStatements(env.DB,{inviteHash,userUuid:inviteeId,now,claim})
  ]);
}

test("actual referral SQL awards once after five in-window codes and registrations", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql",import.meta.url),"utf8"));
  db.prepare("INSERT INTO users(id) VALUES ('inviter')").run();
  for(let i=1;i<=5;i++) {
    const now=start+i*100;
    const result=await applyCampaignRegistration(db,{
      inviteId:"campaign-invite-"+i, inviterId:"inviter", inviteHash:"campaign-hash-"+i,
      inviteCreatedAt:start, inviteeId:"campaign-invitee-"+i, now
    });
    assert.equal(result[0].results.length,1);
    assert.equal(result[1].meta.changes,1);
  }
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM christmas_referrals WHERE inviter_user_id='inviter'").get().count,5);
  const account=db.prepare("SELECT balance,christmas_balance,christmas_granted_credits,christmas_expires_at FROM secure_drop_credit_accounts WHERE user_id='inviter' AND month_key='2026-12'").get();
  assert.equal(account.balance,100);
  assert.equal(account.christmas_balance,100);
  assert.equal(account.christmas_granted_credits,100);
  assert.equal(account.christmas_expires_at,end); // credits stay valid until 2027-01-01 00:00 JST
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM christmas_credit_ledger WHERE user_id='inviter' AND reason='christmas_award'").get().count,1);

  const sixth=await applyCampaignRegistration(db,{
    inviteId:"campaign-invite-6", inviterId:"inviter", inviteHash:"campaign-hash-6",
    inviteCreatedAt:start, inviteeId:"campaign-invitee-6", now:start+700
  });
  assert.equal(sixth[0].results.length,1);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM christmas_referrals WHERE inviter_user_id='inviter'").get().count,6);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM christmas_credit_ledger WHERE user_id='inviter' AND reason='christmas_award'").get().count,1);
  db.close();
});

test("actual referral SQL rejects old invitation codes and registrations at the exclusive end", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql",import.meta.url),"utf8"));
  db.prepare("INSERT INTO users(id) VALUES ('inviter')").run();
  await applyCampaignRegistration(db,{
    inviteId:"old-code", inviterId:"inviter", inviteHash:"old-code-hash",
    inviteCreatedAt:start-1, inviteeId:"old-code-user", now:start+100
  });
  await applyCampaignRegistration(db,{
    inviteId:"end-code", inviterId:"inviter", inviteHash:"end-code-hash",
    inviteCreatedAt:start, inviteeId:"end-code-user", now:registrationEnd // 2026-12-27 00:00 JST: outside
  });
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM christmas_referrals").get().count,0);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM secure_drop_credit_accounts WHERE user_id='inviter'").get().count,0);
  db.close();
});

test("registration at 2026-12-26 23:59 JST counts, at 2026-12-27 00:00 JST does not", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql",import.meta.url),"utf8"));
  db.prepare("INSERT INTO users(id) VALUES ('inviter')").run();
  await applyCampaignRegistration(db,{
    inviteId:"last-minute", inviterId:"inviter", inviteHash:"last-minute-hash",
    inviteCreatedAt:registrationEnd-120_000, inviteeId:"last-minute-user", now:registrationEnd-60_000 // 2026-12-26 23:59 JST
  });
  await applyCampaignRegistration(db,{
    inviteId:"too-late", inviterId:"inviter", inviteHash:"too-late-hash",
    inviteCreatedAt:registrationEnd-120_000, inviteeId:"too-late-user", now:registrationEnd // 2026-12-27 00:00 JST
  });
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM christmas_referrals WHERE inviter_user_id='inviter'").get().count,1);
  db.close();
});

test("download request IDs cannot be replayed after the five-minute retry window", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql",import.meta.url),"utf8"));
  seedDownload(db,{bonus:0,monthly:3,now:start+100});
  const env={DB:new SQLiteD1(db)};
  const operation={requestId:"abababab-abab-4aba-8aba-abababababab",transferId:"transfer-1",userId:"recipient",month:"2026-12",credits:3,now:start+100};
  assert.equal((await consumeSecureDropDownload(env,operation)).ok,true);
  const expiredRetry=await consumeSecureDropDownload(env,{...operation,now:operation.now+5*60*1000+1});
  assert.equal(expiredRetry.ok,false);
  assert.equal(expiredRetry.retryLimit,true);
  assert.equal(db.prepare("SELECT balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get().balance,0);
  assert.equal(db.prepare("SELECT download_count FROM secure_drop_transfers WHERE id='transfer-1'").get().download_count,3);
  db.close();
});

test("referral progress survives the 7-day used-invite purge", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql",import.meta.url),"utf8"));
  db.prepare("INSERT INTO users(id) VALUES ('inviter')").run();
  await applyCampaignRegistration(db,{
    inviteId:"purge-invite", inviterId:"inviter", inviteHash:"purge-hash",
    inviteCreatedAt:start, inviteeId:"purge-invitee", now:start+100
  });
  db.prepare("DELETE FROM registration_invites WHERE id='purge-invite'").run();
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM christmas_referrals WHERE inviter_user_id='inviter'").get().count,1);
  db.close();
});

test("Christmas-only upload debit is refunded in full to the Christmas balance", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql",import.meta.url),"utf8"));
  const now=start+800;
  // Christmas balance 95 after a 5-credit Christmas-only debit; the
  // monthly balance was never touched and has no ledger row, which is
  // exactly the case the stale/R2/preempt paths used to refund as zero.
  seedDownload(db,{bonus:95,monthly:90,now});
  const month=secureDropMonthKey(now);
  db.prepare("INSERT INTO christmas_credit_ledger(id,user_id,delta,reason,reference_id,created_at) VALUES ('upload:xmas-only','recipient',-5,'christmas_upload_debit','xmas-only',?)").run(now);
  const env={DB:new SQLiteD1(db)};
  assert.deepEqual(await refundCredits(env,"recipient",month,null,"xmas-only",now),{christmas:5,monthly:0});
  await refundCredits(env,"recipient",month,null,"xmas-only",now); // idempotent retry
  const account=db.prepare("SELECT balance,christmas_balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get();
  assert.equal(account.christmas_balance,100);
  assert.equal(account.balance,90,"monthly balance must not absorb the Christmas refund");
  assert.equal(db.prepare("SELECT delta FROM christmas_credit_ledger WHERE reason='christmas_refund'").get().delta,5);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM secure_drop_credit_ledger WHERE reason='upload_refund'").get().count,0);
  db.close();
});

test("mixed Christmas/monthly upload debit refunds each side from its own ledger", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql",import.meta.url),"utf8"));
  const now=start+900;
  seedDownload(db,{bonus:98,monthly:99,now});
  const month=secureDropMonthKey(now);
  db.prepare("INSERT INTO christmas_credit_ledger(id,user_id,delta,reason,reference_id,created_at) VALUES ('upload:mixed','recipient',-2,'christmas_upload_debit','mixed',?)").run(now);
  db.prepare("INSERT INTO secure_drop_credit_ledger(id,user_id,month_key,delta,reason,reference_id,created_at) VALUES ('debit:mixed','recipient',?,-1,'upload_debit','mixed',?)").run(month,now);
  const env={DB:new SQLiteD1(db)};
  // Even a caller that only knows the monthly portion (1) must not
  // shrink or convert the Christmas portion (2).
  assert.deepEqual(await refundCredits(env,"recipient",month,1,"mixed",now),{christmas:2,monthly:1});
  await refundCredits(env,"recipient",month,1,"mixed",now);
  const account=db.prepare("SELECT balance,christmas_balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get();
  assert.equal(account.christmas_balance,100);
  assert.equal(account.balance,100);
  assert.equal(db.prepare("SELECT delta FROM christmas_credit_ledger WHERE reason='christmas_refund'").get().delta,2);
  assert.equal(db.prepare("SELECT delta FROM secure_drop_credit_ledger WHERE reason='upload_refund'").get().delta,1);
  db.close();
});

test("refund after Christmas expiry does not convert expired value into monthly balance", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql",import.meta.url),"utf8"));
  const now=start+1000;
  // Christmas balance already expired; monthly balance 90 after a
  // 1-credit monthly debit, Christmas debit was 2.
  seedDownload(db,{bonus:98,monthly:90,now,expires:now-1});
  const month=secureDropMonthKey(now);
  db.prepare("INSERT INTO christmas_credit_ledger(id,user_id,delta,reason,reference_id,created_at) VALUES ('upload:expired','recipient',-2,'christmas_upload_debit','expired',?)").run(now);
  db.prepare("INSERT INTO secure_drop_credit_ledger(id,user_id,month_key,delta,reason,reference_id,created_at) VALUES ('debit:expired','recipient',?,-1,'upload_debit','expired',?)").run(month,now);
  const env={DB:new SQLiteD1(db)};
  assert.deepEqual(await refundCredits(env,"recipient",month,3,"expired",now),{christmas:0,monthly:1});
  const account=db.prepare("SELECT balance,christmas_balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get();
  assert.equal(account.balance,91,"only the monthly debit returns; no conversion of the expired 2");
  assert.equal(account.christmas_balance,98);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM christmas_credit_ledger WHERE reason='christmas_refund'").get().count,0);
  assert.equal(db.prepare("SELECT delta FROM secure_drop_credit_ledger WHERE reason='upload_refund'").get().delta,1);
  db.close();
});

test("a legacy partial refund is topped up to the full split, never double-paid", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql",import.meta.url),"utf8"));
  const now=start+1100;
  // Debits: Christmas 3, monthly 2. A legacy path already refunded 2
  // of the Christmas side and none of the monthly side.
  seedDownload(db,{bonus:99,monthly:98,now});
  const month=secureDropMonthKey(now);
  db.prepare("INSERT INTO christmas_credit_ledger(id,user_id,delta,reason,reference_id,created_at) VALUES ('upload:partial','recipient',-3,'christmas_upload_debit','partial',?)").run(now);
  db.prepare("INSERT INTO christmas_credit_ledger(id,user_id,delta,reason,reference_id,created_at) VALUES ('refund:partial','recipient',2,'christmas_refund','partial',?)").run(now);
  db.prepare("INSERT INTO secure_drop_credit_ledger(id,user_id,month_key,delta,reason,reference_id,created_at) VALUES ('debit:partial','recipient',?,-2,'upload_debit','partial',?)").run(month,now);
  const env={DB:new SQLiteD1(db)};
  assert.deepEqual(await refundCredits(env,"recipient",month,null,"partial",now),{christmas:1,monthly:2});
  await refundCredits(env,"recipient",month,null,"partial",now);
  const account=db.prepare("SELECT balance,christmas_balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get();
  assert.equal(account.christmas_balance,100);
  assert.equal(account.balance,100);
  assert.equal(db.prepare("SELECT delta FROM christmas_credit_ledger WHERE reason='christmas_refund'").get().delta,3);
  assert.equal(db.prepare("SELECT delta FROM secure_drop_credit_ledger WHERE reason='upload_refund'").get().delta,2);
  db.close();
});

test("paid downloads beyond the free limit satisfy the 0013 CHECK constraint", async () => {
  const db=fixture();
  db.exec(await readFile(new URL("../database/d1-migrations/0025_christmas_fair_2026.sql",import.meta.url),"utf8"));
  // Two free downloads used; fixture schema carries the production
  // CHECK (download_count BETWEEN 0 AND 3), so incrementing
  // download_count past 3 would throw here exactly as in production.
  seedDownload(db,{bonus:0,monthly:10,downloadCount:2,paidCount:0,now:start+1200});
  const env={DB:new SQLiteD1(db)};
  const base={transferId:"transfer-1",userId:"recipient",month:"2026-12",credits:3};
  // 3rd download: still free.
  assert.equal((await consumeSecureDropDownload(env,{...base,requestId:"11111111-1111-4111-8111-111111111111",now:start+1201})).ok,true);
  let transfer=db.prepare("SELECT download_count,paid_download_count FROM secure_drop_transfers WHERE id='transfer-1'").get();
  assert.deepEqual({...transfer},{download_count:3,paid_download_count:0});
  assert.equal(db.prepare("SELECT balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get().balance,10);
  // 4th and 5th downloads: paid, free count stays capped at 3.
  assert.equal((await consumeSecureDropDownload(env,{...base,requestId:"22222222-2222-4222-8222-222222222222",now:start+1202})).ok,true);
  assert.equal((await consumeSecureDropDownload(env,{...base,requestId:"33333333-3333-4333-8333-333333333333",now:start+1203})).ok,true);
  transfer=db.prepare("SELECT download_count,paid_download_count FROM secure_drop_transfers WHERE id='transfer-1'").get();
  assert.deepEqual({...transfer},{download_count:3,paid_download_count:2});
  assert.equal(db.prepare("SELECT balance FROM secure_drop_credit_accounts WHERE user_id='recipient'").get().balance,4);
  assert.equal(secureDropDownloadTotal(transfer.download_count,transfer.paid_download_count),5);
  // Display total never double-counts, including legacy rows above 3.
  assert.equal(secureDropDownloadTotal(4,1),4);
  assert.equal(secureDropDownloadTotal(2,0),2);
  assert.equal(secureDropDownloadTotal(3,2),5);
  db.close();
});

test("every upload-refund path funnels through refundCredits", async () => {
  const source=await readFile(new URL("../worker/secure-drop.js",import.meta.url),"utf8");
  // No path may write a refund ledger row outside refundCredits.
  const refundWrites=source.match(/'christmas_refund'|'upload_refund'/g) || [];
  const refundFn=source.slice(source.indexOf("export async function refundCredits"),
    source.indexOf("async function lookupSenderSigningKey"));
  assert.equal((refundFn.match(/'christmas_refund'|'upload_refund'/g) || []).length,refundWrites.length);
  assert.doesNotMatch(source,/refund:preempt:/);
  // abandon (D1 + R2), preempt, stale cleanup and the R2 deletion job.
  assert.ok((source.match(/await refundCredits\(/g) || []).length>=5);
});
