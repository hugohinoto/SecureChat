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
    const targetUrl = typeof payload.url === "string" && payload.url.startsWith("/") && !payload.url.startsWith("//")
      ? payload.url
      : "/";
    await self.registration.showNotification(title, {
      body,
      icon: "/icon-192.png",
      badge: "/icon-192.png",
      tag: typeof payload.tag === "string" ? payload.tag.slice(0, 120) : "securechat-message",
      data: { url: targetUrl },
      renotify: true
    });
  })());
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const targetUrl = new URL(
    typeof event.notification.data?.url === "string" ? event.notification.data.url : "/",
    self.location.origin
  ).href;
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
