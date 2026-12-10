import test from "node:test";
import assert from "node:assert/strict";
import { PostgresD1Database, toPostgresSql } from "../server/postgres-d1-adapter.js";

test("D1 placeholders become PostgreSQL positional parameters without touching quoted question marks", () => {
  assert.equal(
    toPostgresSql("SELECT '?' AS literal, value FROM example WHERE a=? AND b=?"),
    "SELECT '?' AS literal, value FROM example WHERE a=$1 AND b=$2"
  );
});

test("INSERT OR IGNORE is translated but ordinary INSERT keeps conflict errors", () => {
  assert.equal(
    toPostgresSql("INSERT OR IGNORE INTO sample (id) VALUES (?)"),
    "INSERT INTO sample (id) VALUES ($1) ON CONFLICT DO NOTHING"
  );
  assert.equal(
    toPostgresSql("INSERT INTO sample (id) VALUES (?)"),
    "INSERT INTO sample (id) VALUES ($1)"
  );
});

function fakePool({ failAt = null } = {}) {
  const calls = [];
  const client = {
    async query(sql, values = []) {
      calls.push({ sql, values });
      if (sql === failAt) throw new Error("forced query failure");
      return { rows: [{ value: 7 }], rowCount: 1 };
    },
    release() { calls.push({ sql: "RELEASE" }); }
  };
  return {
    calls,
    async query(sql, values = []) {
      calls.push({ sql, values });
      return { rows: [{ value: 7 }], rowCount: 1 };
    },
    async connect() { return client; }
  };
}

test("D1 first/all/run methods preserve row and changes semantics", async () => {
  const pool = fakePool();
  const db = new PostgresD1Database(pool);
  assert.deepEqual(await db.prepare("SELECT ? AS value").bind(7).first(), { value: 7 });
  assert.deepEqual(await db.prepare("SELECT ? AS value").bind(7).all(), {
    success: true, results: [{ value: 7 }], meta: { changes: 1, rows_read: 1 }
  });
  assert.deepEqual(await db.prepare("UPDATE sample SET value=?").bind(8).run(), {
    success: true, meta: { changes: 1, rows_read: 1 }
  });
});

test("D1 batch runs all statements in one PostgreSQL transaction", async () => {
  const pool = fakePool();
  const db = new PostgresD1Database(pool);
  const result = await db.batch([
    db.prepare("INSERT OR IGNORE INTO sample (id) VALUES (?)").bind("a"),
    db.prepare("UPDATE sample SET value=? WHERE id=?").bind(1, "a")
  ]);
  assert.equal(result.length, 2);
  assert.deepEqual(pool.calls.map(call => call.sql), [
    "BEGIN",
    "INSERT INTO sample (id) VALUES ($1) ON CONFLICT DO NOTHING",
    "UPDATE sample SET value=$1 WHERE id=$2",
    "COMMIT",
    "RELEASE"
  ]);
});

test("D1 batch rolls back all prior statements when a later statement fails", async () => {
  const pool = fakePool({ failAt: "BROKEN SQL" });
  const db = new PostgresD1Database(pool);
  await assert.rejects(() => db.batch([
    db.prepare("UPDATE sample SET value=?").bind(1),
    db.prepare("BROKEN SQL")
  ]), /forced query failure/);
  assert.deepEqual(pool.calls.map(call => call.sql), [
    "BEGIN", "UPDATE sample SET value=$1", "BROKEN SQL", "ROLLBACK", "RELEASE"
  ]);
});
