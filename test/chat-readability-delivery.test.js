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


test("shared workspace sidebar controls are served directly by the Worker", () => {
  const controlsModule = read("worker/workspace-sidebar-controls.js");
  const controlsJs = read("public/workspace-sidebar-controls.js");
  const controlsCss = read("public/workspace-sidebar-controls.css");
  assert.match(worker, /WORKSPACE_SIDEBAR_CONTROLS_CSS, WORKSPACE_SIDEBAR_CONTROLS_JS/);
  assert.ok(worker.includes('url.pathname === "/workspace-sidebar-controls.css"'));
  assert.ok(worker.includes('url.pathname === "/workspace-sidebar-controls.js"'));
  assert.ok(worker.includes('application/javascript; charset=utf-8'));
  assert.ok(worker.includes('text/css; charset=utf-8'));
  assert.ok(wrangler.assets.run_worker_first.includes("/workspace-sidebar-controls.css"));
  assert.ok(wrangler.assets.run_worker_first.includes("/workspace-sidebar-controls.js"));
  const jsDeclaration = "export const WORKSPACE_SIDEBAR_CONTROLS_JS = ";
  const cssDeclaration = "export const WORKSPACE_SIDEBAR_CONTROLS_CSS = ";
  const jsStart = controlsModule.indexOf(jsDeclaration);
  const cssStart = controlsModule.indexOf(cssDeclaration);
  assert.ok(jsStart >= 0 && cssStart > jsStart);
  const jsValue = controlsModule.slice(jsStart + jsDeclaration.length, cssStart).trim();
  const cssValue = controlsModule.slice(cssStart + cssDeclaration.length).trim();
  const deliveredJs = JSON.parse(jsValue.slice(0, jsValue.lastIndexOf(";")).trim());
  const deliveredCss = JSON.parse(cssValue.slice(0, cssValue.lastIndexOf(";")).trim());
  assert.equal(deliveredJs, controlsJs);
  assert.equal(deliveredCss, controlsCss);
});
