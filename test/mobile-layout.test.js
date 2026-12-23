import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const read = path => readFile(new URL(path, import.meta.url), "utf8");

test("mobile chat layout correction is loaded after legacy and shared workspace styles", async () => {
  const html = await read("../public/index.html");
  const styles = [
    "/styles.css?v=20261223-i18nfull1",
    "/workspace-shell.css?v=20261130-1",
    "/chat-readability.css?v=20261130-3",
    "/mobile-layout-fix.css?v=20261219-mobile-christmas"
  ];
  let previous = -1;
  for (const href of styles) {
    const position = html.indexOf('href="' + href + '"');
    assert.ok(position > previous, href + " must load in cascade order");
    previous = position;
  }
});

test("mobile chat panes use a bounded viewport grid and switch without overlapping", async () => {
  const css = await read("../public/mobile-layout-fix.css");
  assert.match(css, /grid-template-rows:\s*auto minmax\(0, 1fr\)/);
  assert.match(css, /height:\s*100dvh/);
  assert.match(css, /body\.mobile-chat[\s\S]*?display:\s*flex !important/);
  assert.match(css, /body\.mobile-list[\s\S]*?display:\s*none !important/);
  assert.match(css, /\.chat-panel > \.timeline[\s\S]*?min-height:\s*0/);
  assert.match(css, /overflow-y:\s*auto !important/);
  assert.match(css, /safe-area-inset-bottom/);
  assert.match(css, /overflow-wrap:\s*anywhere/);
});

test("mobile layout correction does not alter chat application or cryptography logic", async () => {
  const html = await read("../public/index.html");
  const css = await read("../public/mobile-layout-fix.css");
  assert.match(html, /src="\/app\.js(?:\?v=[A-Za-z0-9._-]+)?"/);
  assert.doesNotMatch(css, /<script|javascript:/i);
  assert.match(html, /mobile-layout-fix\.css/);
});


test("mobile Christmas greeting and toggle stay in explicit compact sidebar grid rows", async () => {
  const css = await read("../public/mobile-layout-fix.css");
  assert.match(css, /\.christmas-greeting-sidebar\s*\{[\s\S]*?grid-row:\s*3/);
  assert.match(css, /\.christmas-toggle\s*\{[\s\S]*?grid-row:\s*3/);
  assert.match(css, /\.language-control\s*\{[\s\S]*?grid-row:\s*4/);
  assert.match(css, /\.profile-card\s*\{[\s\S]*?grid-row:\s*4/);
  assert.match(css, /min-height:\s*198px/);
});


test("mobile group member details scroll independently and keep member actions compact", async () => {
  const css = await read("../public/mobile-layout-fix.css");
  assert.match(css, /\.chat-panel > \.group-panel\s*\{[\s\S]*?max-height:\s*min\(34dvh, 260px\)/);
  assert.match(css, /\.group-panel\[hidden\]\s*\{\s*display:\s*none !important/);
  assert.match(css, /\.group-panel \.group-member-row > span\s*\{[\s\S]*?overflow-wrap:\s*anywhere/);
  assert.match(css, /\.group-panel \.crypto-v2-button\s*\{[\s\S]*?width:\s*auto/);
  assert.match(css, /-webkit-overflow-scrolling:\s*touch/);
});
