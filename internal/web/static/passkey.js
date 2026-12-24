// Passkey sign-in, setup and confirmation for the dashboard.
(function () {
  "use strict";
  var box = document.querySelector("[data-passkey]");
  if (!box) return;
  var button = box.querySelector("[data-start]"), message = box.querySelector("[data-message]");
  var kind = box.dataset.passkey, base = "/admin/" + kind;
  var token = kind === "setup" ? location.hash.slice(1) : "";
  if (kind === "setup") history.replaceState(null, "", location.pathname);

  function bytes(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(s), function (c) { return c.charCodeAt(0); });
  }
  function text(b) {
    var s = "";
    new Uint8Array(b).forEach(function (c) { s += String.fromCharCode(c); });
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function say(s) { message.textContent = s; message.hidden = !s; }
  async function post(path, body) {
    var res = await fetch(base + path, { method: "POST", headers: { "Content-Type": "application/json", "X-Setup-Token": token }, body: JSON.stringify(body || {}) });
    var out = await res.json().catch(function () { return {}; });
    if (!res.ok) throw new Error(out.error || "Something went wrong. Try again.");
    return out;
  }
  function ids(list) { return (list || []).map(function (c) { return Object.assign({}, c, { id: bytes(c.id) }); }); }

  async function run() {
    say("");
    button.disabled = true;
    try {
      var begun = await post("/begin"), key = begun.options.publicKey, cred, response;
      key.challenge = bytes(key.challenge);
      if (kind === "setup") {
        key.user.id = bytes(key.user.id);
        key.excludeCredentials = ids(key.excludeCredentials);
        cred = await navigator.credentials.create({ publicKey: key });
        response = { attestationObject: text(cred.response.attestationObject), clientDataJSON: text(cred.response.clientDataJSON) };
      } else {
        key.allowCredentials = ids(key.allowCredentials);
        cred = await navigator.credentials.get({ publicKey: key });
        response = { authenticatorData: text(cred.response.authenticatorData), clientDataJSON: text(cred.response.clientDataJSON), signature: text(cred.response.signature), userHandle: cred.response.userHandle ? text(cred.response.userHandle) : null };
      }
      await post("/finish?id=" + encodeURIComponent(begun.id), { id: cred.id, rawId: text(cred.rawId), type: cred.type, response: response });
      if (kind === "confirm") document.getElementById("again").submit();
      else location.assign(box.dataset.next || "/admin");
    } catch (e) {
      say(e.name === "NotAllowedError" ? "The passkey request was cancelled or timed out. Try again." : e.message);
      button.disabled = false;
    }
  }

  if (!window.PublicKeyCredential) {
    button.disabled = true;
    say("This browser doesn't support passkeys. Use a current version of Chrome, Edge, Firefox or Safari.");
  } else if (kind === "setup" && !token) {
    button.disabled = true;
    say("The setup link is incomplete. Copy the whole link, including the part after #.");
  }
  button.addEventListener("click", run);
})();
