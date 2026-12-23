import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";

const read = (path) => readFile(new URL(path, import.meta.url), "utf8");

function runBootScript(hintValue) {
  return read("../public/boot-session-hint.js").then((source) => {
    const loading = { hidden: false };
    const shell = {
      inert: false,
      attributes: {},
      setAttribute(name, value) { this.attributes[name] = value; },
      removeAttribute(name) { delete this.attributes[name]; }
    };
    const classes = new Set();
    let timeoutCallback = null;
    const sandbox = {
      window: {
        localStorage: {
          getItem(key) {
            assert.equal(key, "securechat-session-hint");
            return hintValue;
          }
        },
        setTimeout(callback) { timeoutCallback = callback; }
      },
      document: {
        querySelector(selector) {
          if (selector === "#auth-loading") return loading;
          if (selector === ".workspace-shell") return shell;
          return null;
        },
        documentElement: {
          classList: {
            add(name) { classes.add(name); },
            remove(name) { classes.delete(name); },
            contains(name) { return classes.has(name); }
          }
        }
      }
    };
    vm.runInNewContext(source, sandbox);
    return { loading, shell, classes, fireTimeout: () => timeoutCallback?.() };
  });
}

test("returning signed-in browser sees the workspace skeleton, not the login check card", async () => {
  const { loading, shell, classes } = await runBootScript("1");
  assert.equal(loading.hidden, true);
  // The skeleton is visible but not interactive until the real session
  // check in app.js completes.
  assert.equal(shell.inert, true);
  assert.equal(shell.attributes["aria-busy"], "true");
  assert.ok(classes.has("session-hint-pending"));
});

test("if the app never arrives the checking overlay returns but the skeleton stays inert", async () => {
  const { loading, shell, fireTimeout } = await runBootScript("1");
  fireTimeout();
  assert.equal(loading.hidden, false);
  assert.equal(shell.inert, true);
});

test("without a hint the login check card stays until the session is verified", async () => {
  for (const hint of [null, "", "0", "true"]) {
    const { loading, shell, classes } = await runBootScript(hint);
    assert.equal(loading.hidden, false, String(hint));
    assert.equal(shell.inert, false, String(hint));
    assert.equal(classes.size, 0, String(hint));
  }
});

test("boot hint script never talks to the server and stores no user data", async () => {
  const boot = await read("../public/boot-session-hint.js");
  assert.doesNotMatch(boot, /fetch\(|XMLHttpRequest|sendBeacon|\/api\//);
  assert.doesNotMatch(boot, /setItem/);
  assert.match(boot, /getItem\("securechat-session-hint"\)/);
});

test("index loads the boot script synchronously after the loading overlay", async () => {
  const html = await read("../public/index.html");
  const overlay = html.indexOf('id="auth-loading"');
  const boot = html.indexOf('<script src="/boot-session-hint.js?v=');
  assert.ok(overlay >= 0 && boot > overlay);
  // No inline script: the CSP is script-src 'self'.
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/);
  assert.match(html, /\/app\.js\?v=20261223-boot1/);
});

test("session is checked once at boot and the result is reused by signIn", async () => {
  const app = await read("../public/app.js");
  assert.equal((app.match(/\/api\/auth\/me/g) || []).length, 1);
  const bootstrap = app.slice(app.indexOf("async function bootstrap()"));
  assert.match(bootstrap, /const session=await checkSession\(\);/);
  assert.match(bootstrap, /verifiedBootstrapSession=session;\s*await signIn\(session\.user\);/);
  const signInStart = app.indexOf("async function signIn(user,");
  const signIn = app.slice(signInStart, app.indexOf("function startAuthCheck()", signInStart));
  assert.match(signIn, /const sessionState=verifiedBootstrapSession \|\| await checkSession\(\);/);
});

test("hint is remembered only after server verification and forgotten on sign-out paths", async () => {
  const app = await read("../public/app.js");
  assert.match(app, /localStorage\.setItem\(SESSION_HINT_KEY,"1"\)/);
  const signInStart = app.indexOf("async function signIn(user,");
  const signIn = app.slice(signInStart, app.indexOf("function startAuthCheck()", signInStart));
  // The admin password-change gate runs before the hint is remembered.
  assert.ok(signIn.indexOf("mustChangePassword") < signIn.indexOf("rememberSessionHint();"));
  // Logout, account deletion, session expiry and a definitive signed-out
  // boot result all clear the hint.
  assert.ok((app.match(/forgetSessionHint\(\);/g) || []).length >= 4);
  const logout = app.slice(app.indexOf("async function logout()"), app.indexOf("function userAction"));
  assert.match(logout, /if\(!currentUser\)return;/);
  assert.ok(logout.indexOf("/api/auth/logout") < logout.indexOf("forgetSessionHint();"));
});

test("failed background check falls back to the login gate and releases the skeleton", async () => {
  const app = await read("../public/app.js");
  assert.match(app, /function showAuth\(message=""\) \{ el\.authLoading\.hidden=true; releaseBootSkeleton\(\); el\.gate\.hidden=false;/);
  const bootstrap = app.slice(app.indexOf("async function bootstrap()"));
  assert.match(bootstrap, /if\(!session\.authenticated\|\|!session\.user\)\{\s*forgetSessionHint\(\);\s*el\.authLoading\.hidden=true;\s*showAuth\(\);/);
});

test("announcements and identity confirmation run in parallel with the sidebar", async () => {
  const app = await read("../public/app.js");
  const signInStart = app.indexOf("async function signIn(user,");
  const signIn = app.slice(signInStart, app.indexOf("function startAuthCheck()", signInStart));
  const announcementsAt = signIn.indexOf("void loadPublicAnnouncements();");
  const identityAt = signIn.indexOf("const identityPromise=");
  const sidebarAwaitAt = signIn.indexOf("await refreshSidebar();");
  assert.ok(announcementsAt >= 0 && announcementsAt < sidebarAwaitAt);
  assert.ok(identityAt >= 0 && identityAt < sidebarAwaitAt);
  assert.match(signIn, /await identityPromise;/);
});

test("crypto v2 initialization is deferred until after the workspace is shown", async () => {
  const app = await read("../public/app.js");
  const signInStart = app.indexOf("async function signIn(user,");
  const signIn = app.slice(signInStart, app.indexOf("function startAuthCheck()", signInStart));
  assert.doesNotMatch(signIn, /await initializeCryptoV2IfEnabled\(\)/);
  assert.doesNotMatch(signIn, /await ensureCryptoV2Initialization\(\)/);
  assert.ok(signIn.indexOf("el.gate.hidden=true;") < signIn.indexOf("scheduleCryptoV2Initialization();"));
  assert.match(app, /requestIdleCallback\(run,\{timeout:2000\}\)/);
  // Opening a conversation or sending accelerates initialization on demand.
  const select = app.slice(app.indexOf("async function selectConversation(c)"), app.indexOf("async function selectGroupConversation"));
  assert.match(select, /await ensureCryptoV2Initialization\(\);/);
  const group = app.slice(app.indexOf("async function selectGroupConversation"), app.indexOf("async function loadMessages"));
  assert.match(group, /await ensureCryptoV2Initialization\(\);/);
  const send = app.slice(app.indexOf("async function sendMessage()"), app.indexOf("el.mobileBack.addEventListener"));
  assert.match(send, /if\(cryptoV2InitializationPending\)await ensureCryptoV2Initialization\(\);/);
});

test("existing security gates are not weakened by the faster boot", async () => {
  const app = await read("../public/app.js");
  // Sending is disabled while deferred crypto initialization is pending, so
  // a required-v2 conversation cannot fall back to a legacy send.
  const updateSend = app.slice(app.indexOf("function updateSend()"), app.indexOf("function time("));
  assert.match(updateSend, /cryptoV2InitializationPending/);
  assert.match(updateSend, /cryptoV2Required && activeProtocolVersion!==2/);
  assert.match(updateSend, /activeGroupUnverified\.length>0/);
  // Identity failure still surfaces the sidebar retry panel with password
  // re-entry, and deferred crypto failure does the same.
  assert.match(app, /el\.identitySetupPanel\.hidden=false/);
  assert.match(app, /IDENTITY_BACKUP_PASSWORD_REQUIRED/);
  const finish = app.slice(app.indexOf("async function finishDeferredCryptoInitialization"), app.indexOf("async function checkSession()"));
  assert.match(finish, /identitySetupPanel/);
  assert.match(finish, /runAutomaticCryptoMaintenance\(\{force:true\}\)/);
  // Unverified group members still block sending.
  assert.match(app, /GROUP_MEMBER_UNVERIFIED/);
  // Signing out during deferred initialization must not leave a ready
  // crypto session behind.
  assert.match(app, /initializationUserId/);
  assert.match(app, /currentUser\?\.userId!==initializationUserId/);
});
