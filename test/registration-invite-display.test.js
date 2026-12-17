// Regression coverage for the registration invite display fix.
import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const app = await readFile(new URL("../public/app.js", import.meta.url), "utf8");
const html = await readFile(new URL("../public/index.html", import.meta.url), "utf8");

test("registration invite renderer stays module-scoped", () => {
  assert.doesNotMatch(app, /globalThis\.showOtpCode/);
  assert.match(app, /showOtpCode\(el\.registrationInvite,/);
});

test("registration invite fix busts the cached app module URL", () => {
  assert.match(html, /<script type="module" src="\/app\.js\?v=[A-Za-z0-9._-]+"><\/script>/);
});
