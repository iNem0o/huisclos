"use strict";
// Native-client enrollment. The request arrives in the URL fragment,
// which never reaches the server; it is removed from the address bar at once
// and kept in sessionStorage only to survive the in-page passkey sign-in.
(() => {
  const STORAGE_KEY = "huisclos.connect";
  const output = document.getElementById("status");
  const loginStep = document.getElementById("login-step");
  const approveStep = document.getElementById("approve-step");
  const approveButton = document.getElementById("approve");
  const denyButton = document.getElementById("deny");

  const forget = () => { try { window.sessionStorage.removeItem(STORAGE_KEY); } catch (_) { /* unavailable */ } };
  const remember = (raw) => { try { window.sessionStorage.setItem(STORAGE_KEY, raw); } catch (_) { /* unavailable */ } };
  const recall = () => { try { return window.sessionStorage.getItem(STORAGE_KEY) || ""; } catch (_) { return ""; } };

  let raw = window.location.hash.slice(1);
  window.history.replaceState(null, "", window.location.pathname);
  if (raw) {
    remember(raw);
  } else {
    raw = recall();
  }

  const fromBase64url = (value) => {
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
    return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  };
  const base64url = /^[A-Za-z0-9_-]+$/;
  const audiencePattern = /^[a-z0-9][a-z0-9._-]{0,127}$/;
  const statePattern = /^[A-Za-z0-9._~-]{16,128}$/;
  const controlCharacters = /[\u0000-\u001f\u007f-\u009f]/;

  // parse validates the whole request; any defect rejects it (no redirect).
  const parse = (fragment) => {
    if (!fragment) { return null; }
    const params = new URLSearchParams(fragment);
    const keys = ["csr", "name", "audience", "scope", "redirect_port", "code_challenge", "state"];
    for (const key of params.keys()) { if (!keys.includes(key)) { return null; } }
    if (keys.some((key) => params.getAll(key).length !== 1)) { return null; }
    const request = Object.fromEntries(keys.map((key) => [key, params.get(key)]));
    request.name = request.name.trim();
    const port = /^[0-9]{4,5}$/.test(request.redirect_port) ? Number(request.redirect_port) : 0;
    if (!base64url.test(request.csr) || request.csr.length > 22000 || !request.name || [...request.name].length > 64 ||
        new TextEncoder().encode(request.name).length > 128 || controlCharacters.test(request.name) ||
        !audiencePattern.test(request.audience) || port < 1024 || port > 65535 ||
        !/^[A-Za-z0-9_-]{43}$/.test(request.code_challenge) || !statePattern.test(request.state) ||
        !base64url.test(request.scope)) {
      return null;
    }
    let scope;
    try {
      scope = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(fromBase64url(request.scope)));
    } catch (_) {
      return null;
    }
    if (!Array.isArray(scope) || scope.length === 0 || scope.length > 64 ||
        !scope.every((t) => Array.isArray(t) && t.length === 3 && t.every((v) => typeof v === "string" && v.length > 0) &&
          t[0] === request.audience)) {
      return null;
    }
    request.scope = scope;
    request.redirect_port = port;
    return request;
  };

  const request = parse(raw);
  if (!request) {
    forget();
    huisclos.status(output, "Cette demande d'autorisation est incomplète ou invalide. Relancez la connexion depuis l'application.", true);
    return;
  }
  const callback = (query) => "http://127.0.0.1:" + request.redirect_port + "/callback?" + query +
    "&state=" + encodeURIComponent(request.state);

  const showApproval = (code) => {
    document.getElementById("device-name").textContent = request.name;
    document.getElementById("verification-code").textContent = code;
    document.getElementById("audience").textContent = request.audience;
    const list = document.getElementById("scope");
    list.replaceChildren(...request.scope.map((t) => {
      const item = document.createElement("li");
      const text = document.createElement("code");
      text.textContent = t[0] + " · " + t[1] + " · " + t[2];
      item.append(text);
      return item;
    }));
    loginStep.hidden = true;
    approveStep.hidden = false;
  };

  const reauthenticate = async () => {
    const options = await huisclos.api("reauth/begin", {});
    const credential = await navigator.credentials.get({ publicKey: huisclos.requestOptions(options) });
    await huisclos.api("reauth/finish", { credential: huisclos.credentialJSON(credential) });
  };
  const approve = () => huisclos.api("connect/approve", {
    csr: request.csr, name: request.name, audience: request.audience, scope: request.scope,
    redirect_port: request.redirect_port, code_challenge: request.code_challenge,
  });

  let verificationCode = "";
  const start = async () => {
    try {
      verificationCode = (await huisclos.api("connect/preview", { csr: request.csr })).verification_code;
    } catch (error) {
      forget();
      huisclos.status(output, error.code === "invalid_request"
        ? "La demande de certificat de l'application est invalide. Relancez la connexion depuis l'application."
        : huisclos.explain(error), true);
      return;
    }
    try {
      await huisclos.read("account");
      showApproval(verificationCode);
    } catch (error) {
      if (error.status !== 401) {
        huisclos.status(output, huisclos.explain(error), true);
        return;
      }
      loginStep.hidden = false;
      if (!window.PublicKeyCredential) {
        document.getElementById("login").disabled = true;
        huisclos.status(output, "Ce navigateur ne prend pas en charge les passkeys.", true);
      }
    }
  };

  document.getElementById("login").addEventListener("click", async (event) => {
    event.currentTarget.disabled = true;
    huisclos.status(output, "Suivez les instructions de votre appareil ; avec une clé de sécurité, touchez-la…");
    try {
      const options = await huisclos.api("login/begin", {});
      const credential = await navigator.credentials.get({ publicKey: huisclos.requestOptions(options) });
      await huisclos.api("login/finish", { credential: huisclos.credentialJSON(credential) });
      huisclos.status(output, "");
      showApproval(verificationCode);
    } catch (error) {
      document.getElementById("login").disabled = false;
      document.getElementById("login").focus(); // disabling the button dropped the keyboard focus
      huisclos.status(output, huisclos.explain(error) || "La connexion a échoué.", true);
    }
  });

  approveButton.addEventListener("click", async () => {
    approveButton.disabled = true;
    denyButton.disabled = true;
    huisclos.status(output, "Émission du certificat…");
    try {
      let result;
      try {
        result = await approve();
      } catch (error) {
        if (error.code !== "reauthentication_required") { throw error; }
        huisclos.status(output, "Confirmez avec votre passkey ou touchez votre clé de sécurité…");
        await reauthenticate();
        result = await approve();
      }
      forget();
      huisclos.status(output, "Appareil autorisé. Retour à l'application…");
      window.location.replace(callback("code=" + encodeURIComponent(result.code)));
    } catch (error) {
      approveButton.disabled = false;
      denyButton.disabled = false;
      approveButton.focus(); // disabling the buttons dropped the keyboard focus
      huisclos.status(output, error.code === "scope_exceeds_rights"
        ? "Vous ne détenez pas tous les droits demandés : refusez, puis demandez à l'application un périmètre plus restreint."
        : huisclos.explain(error), true);
    }
  });

  denyButton.addEventListener("click", () => {
    forget();
    approveButton.disabled = true;
    denyButton.disabled = true;
    window.location.replace(callback("error=denied"));
  });

  start();
})();
