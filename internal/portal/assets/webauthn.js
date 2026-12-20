"use strict";
// Shared, dependency-free WebAuthn helpers for the huisclos portal.
const huisclos = (() => {
  const toBuffer = (value) => {
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
    return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0)).buffer;
  };
  const toBase64url = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  const creationOptions = (json) => {
    if (window.PublicKeyCredential && PublicKeyCredential.parseCreationOptionsFromJSON) {
      return PublicKeyCredential.parseCreationOptionsFromJSON(json.publicKey);
    }
    const o = structuredClone(json.publicKey);
    o.challenge = toBuffer(o.challenge);
    o.user.id = toBuffer(o.user.id);
    (o.excludeCredentials || []).forEach((c) => { c.id = toBuffer(c.id); });
    return o;
  };
  const requestOptions = (json) => {
    if (window.PublicKeyCredential && PublicKeyCredential.parseRequestOptionsFromJSON) {
      return PublicKeyCredential.parseRequestOptionsFromJSON(json.publicKey);
    }
    const o = structuredClone(json.publicKey);
    o.challenge = toBuffer(o.challenge);
    (o.allowCredentials || []).forEach((c) => { c.id = toBuffer(c.id); });
    return o;
  };
  const credentialJSON = (credential) => {
    if (typeof credential.toJSON === "function") { return credential.toJSON(); }
    const r = credential.response;
    const response = { clientDataJSON: toBase64url(r.clientDataJSON) };
    if (r.attestationObject) {
      response.attestationObject = toBase64url(r.attestationObject);
      response.transports = typeof r.getTransports === "function" ? r.getTransports() : [];
    } else {
      response.authenticatorData = toBase64url(r.authenticatorData);
      response.signature = toBase64url(r.signature);
      response.userHandle = r.userHandle ? toBase64url(r.userHandle) : null;
    }
    return { id: credential.id, rawId: toBase64url(credential.rawId), type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment || null,
      clientExtensionResults: credential.getClientExtensionResults(), response };
  };
  const api = async (path, body) => {
    const response = await fetch("/_huisclos/api/" + path, {
      method: "POST", credentials: "same-origin", cache: "no-store",
      headers: { "Content-Type": "application/json", "Huisclos-Request": "1" },
      body: JSON.stringify(body || {}),
    });
    return decode(response);
  };
  const decode = async (response) => {
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(payload.error && payload.error.message ? payload.error.message : "La requête a échoué.");
      error.code = payload.error ? payload.error.code : "";
      error.status = response.status;
      throw error;
    }
    return payload;
  };
  const read = async (path) => decode(await fetch("/_huisclos/api/" + path, { credentials: "same-origin", cache: "no-store" }));
  const status = (element, message, isError) => {
    element.textContent = message;
    element.classList.toggle("error", Boolean(isError));
  };
  // Browser WebAuthn errors arrive in English and in generic terms; give the
  // user the actual cause and what to do.
  const explain = (error) => {
    switch (error && error.name) {
      case "InvalidStateError":
        return "Cet appareil contient déjà une passkey de ce compte : c'est souvent une passkey synchronisée " +
          "(trousseau iCloud, gestionnaire de mots de passe Google…) déjà présente ici. Utilisez un autre appareil, " +
          "un autre gestionnaire ou une clé de sécurité.";
      case "NotAllowedError":
        return "Opération annulée ou délai dépassé. Recommencez quand l'appareil est prêt.";
      case "SecurityError":
        return "Ce navigateur refuse la passkey pour cette adresse (connexion non sécurisée ou domaine inattendu).";
      case "NotSupportedError":
        return "Cet appareil ne propose pas de passkey compatible (vérification de l'utilisateur requise).";
      default:
        return (error && error.message) || "L'opération a échoué.";
    }
  };
  return { creationOptions, requestOptions, credentialJSON, api, read, status, explain };
})();
