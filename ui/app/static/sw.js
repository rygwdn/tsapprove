"use strict";

// tsapprove service worker: shows a notification and hands taps to the app
// window, which performs navigation itself for iOS Home Screen compatibility.
importScripts("/static/handoff.js");
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("push", (event) => {
  let data = { title: "Root approval requested", body: "An approval request is waiting.", url: "/" };
  try {
    if (event.data) data = Object.assign(data, event.data.json());
  } catch (e) {
    if (event.data) data.body = event.data.text();
  }
  event.waitUntil(self.registration.showNotification(data.title, {
    body: data.body,
    tag: data.tag || undefined,
    data: { url: data.url || "/" },
  }));
});

self.addEventListener("notificationclick", (event) => {
  event.preventDefault();
  event.notification.close();
  event.waitUntil((async () => {
    const target = await self.TSApproveHandoff.save(
      (event.notification.data && event.notification.data.url) || "/"
    );
    const clients = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const client = clients.find((c) => {
      try { return new URL(c.url).origin === self.location.origin; } catch (_) { return false; }
    });
    if (client) {
      client.postMessage({ type: "tsapprove-notification-click", url: target });
      try { await client.focus(); } catch (_) {}
      return;
    }
    // Cold launch fallback. iOS may still restore start_url; handoff.js polls
    // CacheStorage on that page and redirects to the saved target itself.
    return self.clients.openWindow(target);
  })());
});
