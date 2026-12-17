/* SecureChat Web Push service worker. Never display message plaintext in a push payload. */
self.addEventListener("push", (event) => {
  event.waitUntil((async () => {
    let payload = {};
    try {
      payload = event.data ? event.data.json() : {};
    } catch {
      payload = {};
    }
    const title = typeof payload.title === "string" ? payload.title.slice(0, 80) : "SecureChat";
    const body = typeof payload.body === "string" ? payload.body.slice(0, 160) : "新しいメッセージがあります。";
    let safeTargetUrl = "/";
    if (typeof payload.url === "string") {
      try {
        const parsed = new URL(payload.url, self.location.origin);
        if (parsed.origin === self.location.origin) safeTargetUrl = parsed.pathname + parsed.search + parsed.hash;
      } catch { safeTargetUrl = "/"; }
    }
    await self.registration.showNotification(title, {
      body,
      tag: typeof payload.tag === "string" ? payload.tag.slice(0, 120) : "securechat-message",
      data: { url: safeTargetUrl },
      renotify: true
    });
  })());
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  let targetUrl = self.location.origin + "/";
  try {
    const parsed = new URL(
      typeof event.notification.data?.url === "string" ? event.notification.data.url : "/",
      self.location.origin
    );
    if (parsed.origin === self.location.origin) targetUrl = parsed.href;
  } catch { /* keep same-origin root */ }
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const client of windows) {
      if (new URL(client.url).origin !== self.location.origin) continue;
      if ("navigate" in client) await client.navigate(targetUrl);
      return client.focus();
    }
    return self.clients.openWindow(targetUrl);
  })());
});
