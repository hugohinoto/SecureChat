import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { readBoundedRequestText } from "../worker/request-body.js";

function makeRequest(chunks, contentLength = null) {
  let index = 0;
  let reads = 0;
  let cancelled = false;
  const body = {
    getReader() {
      return {
        async read() {
          reads++;
          if (index >= chunks.length) return { done: true };
          return { done: false, value: chunks[index++] };
        },
        async cancel() { cancelled = true; },
        releaseLock() {}
      };
    }
  };
  return {
    headers: { get(name) { return name === "Content-Length" ? contentLength : null; } },
    body,
    stats: { get reads() { return reads; }, get cancelled() { return cancelled; } }
  };
}

const bytes = value => new TextEncoder().encode(value);

test("bounded request reader accepts a body exactly at the byte limit", async () => {
  const request = makeRequest([bytes("1234")], "4");
  assert.equal(await readBoundedRequestText(request, 4), "1234");
});

test("bounded request reader enforces the limit when Content-Length is absent", async () => {
  const request = makeRequest([bytes("123"), bytes("45")]);
  await assert.rejects(readBoundedRequestText(request, 4), { message: "REQUEST_TOO_LARGE" });
  assert.equal(request.stats.cancelled, true);
});

test("bounded request reader catches a body larger than an understated Content-Length", async () => {
  const request = makeRequest([bytes("12345")], "1");
  await assert.rejects(readBoundedRequestText(request, 4), { message: "REQUEST_TOO_LARGE" });
  assert.equal(request.stats.cancelled, true);
});

test("bounded request reader rejects an oversized declared length before reading", async () => {
  const request = makeRequest([bytes("1")], "5");
  await assert.rejects(readBoundedRequestText(request, 4), { message: "REQUEST_TOO_LARGE" });
  assert.equal(request.stats.reads, 0);
});

test("bounded request reader counts UTF-8 bytes rather than JavaScript characters", async () => {
  const request = makeRequest([bytes("猫")]);
  await assert.rejects(readBoundedRequestText(request, 2), { message: "REQUEST_TOO_LARGE" });
});

test("bounded request reader rejects malformed Content-Length values", async () => {
  const request = makeRequest([bytes("{}")], "not-a-number");
  await assert.rejects(readBoundedRequestText(request, 4), { message: "REQUEST_TOO_LARGE" });
  assert.equal(request.stats.reads, 0);
});

test("Worker JSON readers use the shared bounded stream reader", async () => {
  const [worker, crypto] = await Promise.all([
    readFile(new URL("../worker/index.js", import.meta.url), "utf8"),
    readFile(new URL("../worker/crypto-api.js", import.meta.url), "utf8")
  ]);
  assert.match(worker, /readBoundedRequestText\(request, 16 \* 1024\)/);
  assert.match(crypto, /readBoundedRequestText\(request, MAX_JSON_BODY\)/);
  assert.doesNotMatch(worker, /request\.json\(\)/);
  assert.doesNotMatch(crypto, /request\.text\(\)/);
});
