"use strict";

// One-shot notification target shared by the service worker and app window.
// iOS can restore an installed PWA at start_url even when the worker asked
// to open a deeper URL, so the page also consumes this record after launch.
(function (root) {
  const CACHE = "tsapprove-notification-handoff-v1";
  const KEY = "/__tsapprove_notification_handoff__";
  const MAX_AGE_MS = 2 * 60 * 1000;

  function sameOriginURL(value) {
    try {
      const url = new URL(value || "/", root.location.origin);
      return url.origin === root.location.origin ? url : new URL("/", root.location.origin);
    } catch (_) {
      return new URL("/", root.location.origin);
    }
  }

  async function save(value) {
    const url = sameOriginURL(value);
    const cache = await caches.open(CACHE);
    await cache.put(KEY, new Response(JSON.stringify({ url: url.href, at: Date.now() })));
    return url.href;
  }

  async function consume() {
    const cache = await caches.open(CACHE);
    const response = await cache.match(KEY);
    if (!response) return null;
    await cache.delete(KEY);
    try {
      const record = await response.json();
      const age = Date.now() - Number(record.at);
      const requested = new URL(record.url);
      if (requested.origin !== root.location.origin || !Number.isFinite(age) || age < 0 || age > MAX_AGE_MS) return null;
      return requested.href;
    } catch (_) {
      return null;
    }
  }

  async function navigate(value) {
    const url = sameOriginURL(value);
    if (url.origin !== root.location.origin) return false;
    const cache = await caches.open(CACHE);
    await cache.delete(KEY);
    root.location.assign(url.href);
    return true;
  }

  root.TSApproveHandoff = { save, consume, navigate, sameOriginURL };
})(typeof self !== "undefined" ? self : window);

// A warm window accepts a worker message. A cold window polls briefly for the
// record the worker saved while iOS restored the PWA at its start URL.
if (typeof window !== "undefined" && typeof navigator !== "undefined" && navigator.serviceWorker) {
  let navigating = false;
  const consumeAndNavigate = async () => {
    if (navigating) return false;
    const target = await window.TSApproveHandoff.consume();
    if (!target) return false;
    navigating = true;
    await window.TSApproveHandoff.navigate(target);
    return true;
  };
  navigator.serviceWorker.addEventListener("message", (event) => {
    const message = event.data;
    if (!message || message.type !== "tsapprove-notification-click") return;
    try {
      const target = new URL(message.url);
      if (target.origin !== window.location.origin) return;
      navigating = true;
      void window.TSApproveHandoff.navigate(target.href);
    } catch (_) {}
  });
  let attempts = 0;
  const poll = async () => {
    if (navigating || attempts++ >= 80) return;
    try { if (await consumeAndNavigate()) return; } catch (_) {}
    setTimeout(poll, 250);
  };
  void poll();
}
