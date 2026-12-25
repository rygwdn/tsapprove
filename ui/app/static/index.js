"use strict";

// Root page behaviour: register the service worker, let the approver enable
// device notifications, and keep the list fresh.
(function () {
  const btn = document.getElementById("enable-push");
  const statusEl = document.getElementById("push-status");

  function setStatus(text, cls) {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.className = cls || "";
  }

  function urlBase64ToUint8Array(base64String) {
    const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
    const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
    const raw = atob(base64);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  }

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch((err) => {
      console.warn("service worker registration failed", err);
    });
  }

  async function enablePush() {
    if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window)) {
      setStatus("This browser does not support web push. On iPhone, add this page to your Home Screen first and open it from there.", "err");
      return;
    }
    try {
      const perm = await Notification.requestPermission();
      if (perm !== "granted") {
        setStatus("Notification permission was not granted.", "err");
        return;
      }
      const reg = await navigator.serviceWorker.ready;
      const keyResp = await fetch("/push/key");
      if (!keyResp.ok) throw new Error("could not fetch the push key (" + keyResp.status + ")");
      const { key } = await keyResp.json();
      let sub = await reg.pushManager.getSubscription();
      if (!sub) {
        sub = await reg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: urlBase64ToUint8Array(key),
        });
      }
      const resp = await fetch("/push/subscribe", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Tsapprove-Request": "1" },
        body: JSON.stringify(sub.toJSON()),
      });
      if (!resp.ok) throw new Error("the server refused the subscription (" + resp.status + ")");
      setStatus("Notifications are enabled on this device.", "ok");
      if (btn) btn.disabled = true;
    } catch (err) {
      setStatus("Could not enable notifications: " + (err && err.message ? err.message : "error"), "err");
    }
  }

  if (btn) btn.addEventListener("click", enablePush);

  // The event stream reconnects itself and sends a catch-up invalidation.
  // Refresh only the list sections so the open stream survives each update.
  const events = new EventSource("/events");
  let refreshing = false;
  let refreshQueued = false;
  events.addEventListener("refresh", async () => {
    refreshQueued = true;
    if (refreshing) return;
    refreshing = true;
    try {
      while (refreshQueued) {
        refreshQueued = false;
        const resp = await fetch("/", { cache: "no-store" });
        if (!resp.ok) continue;
        const incoming = new DOMParser().parseFromString(await resp.text(), "text/html");
        const currentSections = document.querySelectorAll("main > section");
        const nextSections = incoming.querySelectorAll("main > section");
        for (let i = 1; i < Math.min(currentSections.length, nextSections.length); i++) {
          currentSections[i].innerHTML = nextSections[i].innerHTML;
        }
      }
    } catch (_) {
      // EventSource will reconnect and the next catch-up refresh retries.
    } finally {
      refreshing = false;
    }
  });
})();
