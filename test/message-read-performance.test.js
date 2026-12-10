import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const worker = readFileSync(new URL("../worker/index.js", import.meta.url), "utf8");

test("message polling filters expired messages without issuing a D1 cleanup write", () => {
  const start = worker.indexOf('if (sub === "messages" && method === "GET") {');
  const end = worker.indexOf('if (sub === "messages" && method === "POST") {', start);
  assert.notEqual(start, -1, "message GET route must exist");
  assert.notEqual(end, -1, "message POST route must follow the GET route");
  const getRoute = worker.slice(start, end);

  assert.doesNotMatch(getRoute, /DELETE\\s+FROM\\s+encrypted_messages/i);
  assert.match(getRoute, /expires_at>\\?/);
});

test("scheduled maintenance still physically deletes expired encrypted messages", () => {
  assert.match(worker, /DELETE FROM encrypted_messages WHERE expires_at <= \?/);
});
