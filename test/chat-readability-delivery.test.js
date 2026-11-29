import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (path) => readFileSync(new URL("../" + path, import.meta.url), "utf8");
const worker = read("worker/index.js");
const cssModule = read("worker/chat-readability.js");
const cssFile = read("public/chat-readability.css");
const wrangler = JSON.parse(read("wrangler.jsonc"));

test("chat readability stylesheet is served by the Worker rather than relying on static asset upload", () => {
  assert.match(worker, /import \{ CHAT_READABILITY_CSS \} from "\.\/chat-readability\.js"/);
  assert.ok(worker.includes('url.pathname === "/chat-readability.css"'));
  assert.ok(worker.includes("new Response(body,"));
  assert.ok(worker.includes('"Content-Type": "text/css; charset=utf-8"'));
  assert.ok(worker.includes("CHAT_READABILITY_CSS"));
  assert.ok(wrangler.assets.run_worker_first.includes("/chat-readability.css"));
});

test("Worker adds the Chat-only stylesheet link even when an older index asset is served", () => {
  assert.ok(worker.includes("async function injectChatReadabilityLink(response, request)"));
  assert.ok(worker.includes('html.includes(\'href="/chat-readability.css\')'));
  assert.ok(worker.includes('href="/chat-readability.css?v=20261130-2"'));
  assert.ok(worker.includes('if (url.pathname === "/")'));
  assert.ok(worker.includes('if (url.pathname === "/index.html")'));
  assert.ok(worker.includes("injectChatReadabilityLink(indexResponse, request)"));
});

test("Worker-delivered stylesheet matches the reviewed public Chat stylesheet", () => {
  const declaration = "export const CHAT_READABILITY_CSS = ";
  const start = cssModule.indexOf(declaration);
  const end = cssModule.lastIndexOf(";");
  assert.ok(start >= 0 && end > start, "expected the stylesheet module to export a serialized CSS string");
  const delivered = JSON.parse(cssModule.slice(start + declaration.length, end).trim());
  assert.equal(delivered, cssFile);
  assert.ok(delivered.includes(".chat-panel .message-bubble"));
  assert.ok(delivered.includes("font-size: 15px"));
});
