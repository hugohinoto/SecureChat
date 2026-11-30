import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = path => readFileSync(new URL("../" + path, import.meta.url), "utf8");

test("profile avatars use a fixed set of shared static templates", () => {
  const avatar = read("public/avatar.js");
  const settings = read("public/settings.html");
  const migration = read("database/d1-migrations/0021_user_avatar.sql");
  const keys = ["blue", "violet", "mint", "amber", "rose", "graphite"];
  for (const key of keys) {
    assert.ok(avatar.includes('"'+key+'"'));
    assert.ok(settings.includes('data-avatar-key="'+key+'"'));
    assert.ok(read("public/avatars/"+key+".svg").includes("<svg"));
  }
  assert.match(migration, /avatar_key TEXT NOT NULL DEFAULT 'blue'/);
  assert.match(migration, /CHECK \(avatar_key IN/);
  assert.doesNotMatch(settings, /type=["']file["']/i);
});

test("avatar API accepts only preset keys and stores no image bytes", () => {
  const worker = read("worker/index.js");
  assert.match(worker, /path === "\/api\/profile\/avatar"/);
  assert.match(worker, /allowedAvatarKeys = new Set\(\["blue", "violet", "mint", "amber", "rose", "graphite"\]\)/);
  assert.match(worker, /UPDATE users SET avatar_key=\? WHERE id=\?/);
  assert.match(worker, /INVALID_AVATAR_KEY/);
  assert.match(worker, /SELECT u\.user_id, u\.locale, u\.avatar_key/);
  assert.match(worker, /avatarKey: profile\?\.avatar_key \|\| "blue"/);
});

test("selected avatar is saved from settings and displayed in contact profiles and SecureDrop", () => {
  const settings = read("public/settings.js");
  const chat = read("public/app.js");
  const drop = read("public/secure-drop-app.js");
  assert.match(settings, /api\("\/api\/profile\/avatar", \{ method:"PUT"/);
  assert.match(settings, /settings-avatar-reset/);
  assert.match(chat, /showContactProfile\(c\.userId,c\.locale,c\.avatarKey\)/);
  assert.match(chat, /renderAvatar\(el\.contactProfileAvatar, avatarKey/);
  assert.match(drop, /renderAvatar\(ui\.avatar, currentUser\.avatarKey/);
});

test("avatar settings labels are translated in all supported locales", async () => {
  const { translations, SUPPORTED_LOCALES } = await import("../public/i18n.js?avatar-locale-test");
  const keys = ["settings.avatar.title", "settings.avatar.description", "settings.avatar.blue",
    "settings.avatar.violet", "settings.avatar.mint", "settings.avatar.amber",
    "settings.avatar.rose", "settings.avatar.graphite", "settings.avatar.save",
    "settings.avatar.reset", "settings.avatar.saving", "settings.avatar.saved",
    "settings.avatar.saveFailed"];
  for (const locale of SUPPORTED_LOCALES) {
    for (const key of keys) assert.equal(typeof translations[locale][key], "string", locale+" missing "+key);
  }
});
