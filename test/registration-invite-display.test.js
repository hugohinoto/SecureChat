import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const app = await readFile(new URL("../public/app.js", import.meta.url), "utf8");
const html = await readFile(new URL("../public/index.html", import.meta.url), "utf8");

test("registration invite renderer is explicitly exposed across the module boundary", () => {
  assert.match(app, /globalThis\.showOtpCode\s*=\s*showOtpCode\s*;/);
  assert.match(app, /globalThis\.showOtpCode\(el\.registrationInvite,/);
});

test("registration invite fix busts the cached app module URL", () => {
  assert.match(html, /<script type="module" src="\/app\.js\?v=20261202-registration-invite-fix1"><\/script>/);
});
