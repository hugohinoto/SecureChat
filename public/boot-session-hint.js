// Runs synchronously while index.html is parsed, before first paint.
//
// If this browser was signed in last time, hide the "checking login"
// overlay so the workspace skeleton is visible immediately, and keep the
// skeleton inert until app.js finishes the real session check in the
// background. The hint is display-only: it holds no user data, is never
// sent to the server, and never grants access. app.js still verifies the
// session with the server and falls back to the login gate on failure,
// and it clears the hint on logout and on a definitive signed-out result.
(function () {
  var hint = null;
  try {
    hint = window.localStorage.getItem("securechat-session-hint");
  } catch (error) {
    hint = null;
  }
  if (hint !== "1") return;
  var loading = document.querySelector("#auth-loading");
  if (loading) loading.hidden = true;
  var shell = document.querySelector(".workspace-shell");
  if (shell) {
    shell.inert = true;
    shell.setAttribute("aria-busy", "true");
  }
  document.documentElement.classList.add("session-hint-pending");
  // If app.js never arrives (network failure), do not leave a bare
  // skeleton on screen forever: bring the checking overlay back. The
  // skeleton stays inert either way until app.js releases it, so a slow
  // check can never be raced by clicks on the workspace.
  window.setTimeout(function () {
    if (!document.documentElement.classList.contains("session-hint-pending")) return;
    if (loading) loading.hidden = false;
  }, 20000);
})();
