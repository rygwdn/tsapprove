"use strict";

// The approval page's only job in the ceremony: fetch the daemon's WebAuthn
// options, hand them to the platform authenticator unchanged, and POST the
// resulting assertion back for daemon-side verification. The challenge in the
// options is the daemon's statement-derived challenge; this script never
// touches it.

const script = document.currentScript || document.querySelector("script[src*='app.js']");
const id = script && script.dataset.id;
const statusEl = document.getElementById("status");
const approveBtn = document.getElementById("approve");

function setStatus(text, cls) {
  if (!statusEl) return;
  statusEl.textContent = text;
  statusEl.className = cls || "";
}

async function approve() {
  if (!id || !approveBtn) return;
  approveBtn.disabled = true;
  try {
    const resp = await fetch("/a/" + encodeURIComponent(id) + "/begin", { method: "POST", headers: { "X-Tsapprove-Request": "1" } });
    if (!resp.ok) {
      setStatus("The daemon refused to start the ceremony (" + resp.status + ").", "err");
      approveBtn.disabled = false;
      return;
    }
    const options = await resp.json();
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
    const assertion = await navigator.credentials.get({ publicKey });
    if (!assertion) {
      setStatus("No assertion was returned by the authenticator.", "err");
      approveBtn.disabled = false;
      return;
    }
    const post = await fetch("/a/" + encodeURIComponent(id) + "/assert", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tsapprove-Request": "1" },
      body: JSON.stringify(assertion.toJSON()),
    });
    const body = await post.json().catch(() => null);
    if (post.ok && body && body.ok) {
      setStatus("Approved. The command is running; the submitting terminal shows the result.", "ok");
      return; // keep the button disabled: the record is consumed
    }
    const why = body && (body.error || body.reason) ? " — " + (body.error || body.reason) : "";
    setStatus("The assertion was rejected (" + post.status + why + ").", "err");
    approveBtn.disabled = false;
  } catch (err) {
    // Includes the user cancelling the passkey prompt.
    setStatus("Approval did not complete: " + (err && err.message ? err.message : "error"), "err");
    approveBtn.disabled = false;
  }
}

if (approveBtn) {
  approveBtn.addEventListener("click", approve);
}
