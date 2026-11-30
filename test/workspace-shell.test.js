import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (name) => readFileSync(new URL("../public/" + name, import.meta.url), "utf8");
const chat = read("index.html");
const drop = read("secure-drop.html");
const settings = read("settings.html");
const shellCss = read("workspace-shell.css");
const dropApp = read("secure-drop-app.js");
const settingsApp = read("settings.js");

const pages = [
  { name: "Chat", html: chat, active: "/", userId: "profile-name", logoutId: "logout-button" },
  { name: "SecureDrop", html: drop, active: "/secure-drop.html", userId: "service-user", logoutId: "service-logout" },
  { name: "User Settings", html: settings, active: null, userId: "settings-profile-name", logoutId: "settings-logout" }
];

function sidebarOf(html) {
  const match = html.match(/<aside class="workspace-sidebar glass-panel"[\s\S]*?<\/aside>/);
  assert.ok(match, "expected the persistent common workspace sidebar");
  return match[0];
}

test("Chat, SecureDrop, and User Settings render the same workspace navigation structure", () => {
  const hrefs = ['href="/"', 'href="/secure-drop.html"'];
  const requiredClasses = [
    "brand", "brand-mark", "sidebar-section-label", "workspace-card",
    "workspace-navigation", "workspace-nav-link", "language-control",
    "profile-card", "profile-avatar", "profile-copy", "profile-edit"
  ];
  for (const page of pages) {
    const sidebar = sidebarOf(page.html);
    for (const token of requiredClasses) {
      assert.match(sidebar, new RegExp('class="[^"]*\\b' + token + '\\b[^"]*"'), page.name + " sidebar missing " + token);
    }
    for (const href of hrefs) assert.ok(sidebar.includes(href), page.name + " sidebar missing " + href);
    if (page.active) {
      assert.match(sidebar, new RegExp('class="workspace-nav-link active" href="' + page.active.replace(/[.*+?^$|()\\[\\]{}\\\\]/g, "\\\\    assert.match(sidebar, new RegExp('class="workspace-nav-link active" href="' + page.active.replace(/[.*+?^$|()\[\]{}\\]/g, "\\$&") + '" aria-current="page"'));
    assert.equal((sidebar.match(/class="workspace-nav-link active"/g) || []).length, 1, page.name + " must have exactly one selected mode");") + '" aria-current="page"'));
      assert.equal((sidebar.match(/class="workspace-nav-link active"/g) || []).length, 1, page.name + " must have exactly one selected mode");
    } else {
      assert.equal((sidebar.match(/class="workspace-nav-link active"/g) || []).length, 0, page.name + " must not mark a workspace destination active");
    }
    assert.match(sidebar, /data-language-selector/);
    assert.ok(sidebar.includes('id="' + page.userId + '"'), page.name + " profile name must stay in the common sidebar");
    assert.ok(sidebar.includes('id="' + page.logoutId + '"'), page.name + " logout must stay in the common sidebar");
  }
});

test("chat-only contacts and conversation controls live in the right-side workspace, not the common sidebar", () => {
  const sidebar = sidebarOf(chat);
  assert.doesNotMatch(sidebar, /user-search-input|contact-list|conversation-list|registration-invite-result/);
  assert.match(chat, /<div class="workspace-main chat-main">[\s\S]*?<aside class="sidebar chat-context-panel/);
  assert.match(chat, /id="user-search-input"/);
  assert.match(chat, /id="contact-list"/);
  assert.match(chat, /id="conversation-list"/);
  assert.match(chat, /<section class="chat-panel glass-panel"/);
});

test("settings and SecureDrop right-side content remain inside the shared workspace frame", () => {
  assert.match(drop, /<main class="workspace-shell secure-drop-workspace">[\s\S]*?<div class="workspace-main service-workspace-main">/);
  assert.match(drop, /<section class="service-shell">/);
  assert.match(settings, /<main class="workspace-shell settings-workspace">[\s\S]*?<div class="workspace-main settings-main">/);
  assert.match(settings, /<div class="settings-shell">/);
  assert.equal((drop.match(/<main\b/g) || []).length, 1);
  assert.equal((settings.match(/<main\b/g) || []).length, 1);
  assert.doesNotMatch(settings, /id="settings-language"/);
});

test("responsive workspace navigation stays visible while only the chat sub-pane switches on mobile", () => {
  assert.match(shellCss, /grid-template-columns: minmax\(225px, 260px\) minmax\(0, 1fr\)/);
  assert.match(shellCss, /@media \(max-width: 680px\)/);
  assert.match(shellCss, /\.workspace-sidebar\s*\{[\s\S]*?display: flex !important/);
  assert.match(shellCss, /\.workspace-sidebar \.workspace-navigation\s*\{[\s\S]*?display: flex/);
  assert.match(shellCss, /body\.mobile-chat \.chat-context-panel\s*\{ display: none !important; \}/);
  assert.match(shellCss, /body\.mobile-chat \.chat-main > \.chat-panel\s*\{ display: flex !important; \}/);
  assert.doesNotMatch(shellCss, /body\.mobile-chat \.workspace-sidebar/);
  assert.match(shellCss, /safe-area-inset-top/);
  assert.match(shellCss, /\.workspace-sidebar \.language-control\s*\{[\s\S]*?display: flex !important/);
  assert.match(shellCss, /\.workspace-sidebar \.profile-card\s*\{[\s\S]*?display: flex !important/);
  assert.match(shellCss, /grid-template-rows: 36px 39px 34px/);
  assert.match(shellCss, /safe-area-inset-bottom/);
});

test("each page populates its common profile and keeps logout attached to the shared sidebar", () => {
  assert.match(dropApp, /avatar: \$\("#service-avatar"\)/);
  assert.match(dropApp, /ui\.avatar\.textContent = Array\.from\(currentUser\.userId\)/);
  assert.match(settingsApp, /\$\("#settings-profile-name"\)\.textContent/);
  assert.match(settingsApp, /\$\("#settings-profile-avatar"\)\.textContent/);
  assert.match(settingsApp, /\$\("#settings-logout"\)\.hidden=false/);
  assert.match(settingsApp, /\$\("#settings-logout"\)\.addEventListener\("click"/);
});


test("Chat readability styles improve message, status, composer and contact text without changing other workspace pages", () => {
  const readability = read("chat-readability.css");
  assert.ok(chat.includes('href="/chat-readability.css?v=20261130-2"'));
  assert.match(readability, /\.chat-panel \.message-bubble\s*\{[\s\S]*?font-size: 14px/);
  assert.match(readability, /@media \(max-width: 680px\)[\s\S]*?\.chat-panel \.message-bubble\s*\{[\s\S]*?font-size: 15px/);
  assert.match(readability, /\.chat-panel \.security-copy span\s*\{[\s\S]*?font-size: 12px/);
  assert.match(readability, /\.chat-context-panel \.sidebar-user-button\s*\{[\s\S]*?font-size: 12px/);
  assert.match(readability, /\.chat-panel \.composer textarea\s*\{[\s\S]*?font-size: 15px/);
  assert.doesNotMatch(read("secure-drop.html"), /chat-readability\.css/);
  assert.doesNotMatch(read("settings.html"), /chat-readability\.css/);
});


test("shared workspace profile opens User Settings and desktop sidebar can collapse", () => {
  const controls = read("workspace-sidebar-controls.js");
  const controlsCss = read("workspace-sidebar-controls.css");
  for (const page of pages) {
    assert.ok(page.html.includes('href="/workspace-sidebar-controls.css?v=20261130-30"'), page.name + " loads sidebar controls CSS");
    assert.ok(page.html.includes('src="/workspace-sidebar-controls.js?v=20261130-30"'), page.name + " loads sidebar controls JS");
  }
  for (const page of pages) {
    assert.equal(page.html.includes('href="/settings.html"'), false,
      page.name + " keeps User Settings out of workspace navigation");
  }
  assert.match(controls, /profile-settings-link/);
  assert.match(controls, /href = "\/settings\.html"/);
  assert.match(controls, /workspace-sidebar-toggle/);
  assert.match(controls, /securechat\.workspaceSidebarCollapsed/);
  assert.match(controls, /aria-expanded/);
  assert.match(controlsCss, /\.workspace-shell\.is-sidebar-collapsed/);
  assert.match(controlsCss, /grid-template-columns: 72px minmax\(0, 1fr\)/);
  assert.match(controlsCss, /@media \(max-width: 680px\)[\s\S]*?workspace-sidebar-toggle \{ display: none/);
});


test("account deletion is integrated into User Settings with password and explicit confirmation", () => {
  assert.match(settings, /id="settings-account-deletion"/);
  assert.match(settings, /id="settings-delete-account-form"/);
  assert.match(settings, /id="settings-delete-password"/);
  assert.match(settings, /id="settings-delete-confirmation"/);
  assert.match(settings, /id="settings-delete-admin-notice"/);
  assert.match(settingsApp, /api\("\/api\/auth\/delete",\{method:"POST",body:\{password\}\}\)/);
  assert.match(settingsApp, /confirmation!=="DELETE"/);
  assert.match(settingsApp, /window\.confirm/);
  assert.match(settingsApp, /isAdmin/);
  assert.match(read("settings.css"), /\.settings-delete-form/);
  assert.doesNotMatch(settings, /チャット画面で操作/);
});
