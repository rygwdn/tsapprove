"use strict";

// The first-approver bootstrap page: erase the #key= fragment immediately,
// then run the registration ceremony — claim the window, create the passkey
// with the daemon's options verbatim, and post the attestation back. The
// key lives in this closure only; it is never stored, logged or rendered.

// 1. Erase the key from the address bar at once. After this, a screenshot,
//    share sheet, or copy of the URL no longer contains the key.
let key = null;
if (location.hash.startsWith("#key=")) {
  key = location.hash.slice("#key=".length);
  history.replaceState(null, "", location.pathname + location.search);
}

const statusEl = document.getElementById("status");
const registerBtn = document.getElementById("register");

function setStatus(text, cls) {
  if (!statusEl) return;
  statusEl.textContent = text;
  statusEl.className = cls || "";
}

async function run() {
  if (!key) {
    setStatus("This page needs a setup link from the host administrator. " +
      "No key was found in the URL.", "err");
    return;
  }
  registerBtn.disabled = true;
  try {
    // 2. Claim the window: proves the key, locks the registration to this
    //    connection's identity and device.
    const claim = await fetch("/bootstrap/claim", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tsapprove-Request": "1" },
      body: JSON.stringify({ key }),
    });
    const claimBody = await claim.json().catch(() => null);
    if (!claim.ok || !claimBody || !claimBody.publicKey) {
      const why = claimBody && claimBody.error ? " — " + claimBody.error : "";
      setStatus("The bootstrap window could not be claimed (" + claim.status + why + ").", "err");
      return;
    }
    // Convert the WebAuthn JSON fields to the binary values the browser expects.
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(claimBody.publicKey);
    const attestation = await navigator.credentials.create({ publicKey });
    if (!attestation) {
      setStatus("No credential was returned by the authenticator.", "err");
      return;
    }
    // 4. Hand the attestation to the daemon for verification and registration.
    const finish = await fetch("/bootstrap/finish", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Tsapprove-Request": "1" },
      body: JSON.stringify({ key, credential: attestation.toJSON() }),
    });
    const finishBody = await finish.json().catch(() => null);
    if (finish.ok && finishBody && finishBody.ok) {
      setStatus("Passkey registered. This device and your identity are now " +
        "authorized to approve requests. The bootstrap window is closed.", "ok");
      key = null; // the ceremony is done; the key is dead
      return;
    }
    const why = finishBody && finishBody.error ? " — " + finishBody.error : "";
    setStatus("The registration was rejected (" + finish.status + why + ").", "err");
  } catch (err) {
    setStatus("Setup failed: " + (err && err.message ? err.message : err), "err");
  }
}

window.addEventListener("DOMContentLoaded", () => {
  if (!key) {
    setStatus("This page needs a setup link from the host administrator. " +
      "No key was found in the URL.", "err");
    return;
  }
  registerBtn.hidden = false;
  registerBtn.addEventListener("click", run);
});
