import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const read = (path) => readFile(new URL(path, import.meta.url), "utf8");

test("SecureChat public landing page exposes accurate search metadata and useful text", async () => {
  const html = await read("../public/about.html");
  assert.match(html, /<title>SecureChat \| 招待制プライベートチャット・暗号化メッセージング<\/title>/);
  assert.match(html, /<meta name="description"/);
  assert.match(html, /<link rel="canonical" href="https:\/\/securechat\.hugohinoto\.workers\.dev\/about"/);
  assert.match(html, /招待制/);
  assert.match(html, /プライベートチャット/);
  assert.match(html, /暗号化状態/);
  assert.match(html, /独立したセキュリティ監査は完了していません/);
  assert.match(html, /application\/ld\+json/);
});

test("sitemap contains only public discovery pages and robots points to it", async () => {
  const sitemap = await read("../public/sitemap.xml");
  const robots = await read("../public/robots.txt");
  assert.match(sitemap, /https:\/\/securechat\.hugohinoto\.workers\.dev\//);
  assert.match(sitemap, /https:\/\/securechat\.hugohinoto\.workers\.dev\/about/);
  assert.doesNotMatch(sitemap, /admin|settings|bug-report|secure-drop|api/);
  assert.match(robots, /Sitemap: https:\/\/securechat\.hugohinoto\.workers\.dev\/sitemap\.xml/);
  assert.match(robots, /Disallow: \/api\//);
});

test("authenticated and operational pages explicitly opt out of indexing", async () => {
  for (const file of ["secure-drop.html", "admin.html", "bug-report.html", "settings.html"]) {
    const html = await read("../public/" + file);
    assert.match(html, /<meta name="robots" content="noindex, nofollow">/, file);
  }
});

test("about route is handled by the Worker before static asset routing", async () => {
  const config = JSON.parse(await read("../wrangler.jsonc"));
  const routes = config.assets?.run_worker_first || [];
  for (const route of ["/about", "/about/", "/about.html"]) {
    assert.ok(routes.includes(route), "Missing Worker-first route: " + route);
  }
  const worker = await read("../worker/index.js");
  assert.match(worker, /url\.pathname === "\/about" \|\| url\.pathname === "\/about\/" \|\| url\.pathname === "\/about\.html"/);
  assert.match(worker, /new URL\("\/about\.html", url\)/);
});

test("chat entrypoint links to the public service description", async () => {
  const html = await read("../public/index.html");
  assert.match(html, /href="\/about"/);
  assert.match(html, /rel="canonical"/);
  assert.match(html, /property="og:title"/);
});

test("chat title and description keep the product/category keywords in every locale", async () => {
  const source = await read("../public/i18n.js");
  for (const keyword of ["招待制プライベートチャット", "暗号化メッセージング", "Invitation-only private chat", "encrypted messaging", "邀请制私人聊天", "암호화 메시징", "mensajería cifrada"]) {
    assert.ok(source.includes(keyword), "Missing localized search phrase: " + keyword);
  }
});
