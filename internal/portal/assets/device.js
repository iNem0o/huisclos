"use strict";
(() => {
  const token = window.location.hash.slice(1);
  // The link token never stays in the address bar or history.
  window.history.replaceState(null, "", window.location.pathname);
  const button = document.getElementById("add");
  const output = document.getElementById("status");
  if (!token) {
    button.disabled = true;
    huisclos.status(output, "Ce lien est incomplet : scannez à nouveau le QR code.", true);
    return;
  }
  if (!window.PublicKeyCredential) {
    button.disabled = true;
    huisclos.status(output, "Ce navigateur ne prend pas en charge les passkeys.", true);
    return;
  }
  button.addEventListener("click", async () => {
    button.disabled = true;
    huisclos.status(output, "Suivez les instructions de votre appareil ; avec une clé de sécurité, touchez-la…");
    try {
      const options = await huisclos.api("device/options", { token });
      const credential = await navigator.credentials.create({ publicKey: huisclos.creationOptions(options) });
      await huisclos.api("device/finish", {
        token, credential: huisclos.credentialJSON(credential), name: document.getElementById("name").value,
      });
      huisclos.status(output, "Passkey ajoutée. Redirection vers la connexion…");
      window.setTimeout(() => window.location.assign("/_huisclos/login"), 1500);
    } catch (error) {
      button.disabled = false;
      button.focus(); // disabling the button during the ceremony dropped the keyboard focus
      huisclos.status(output, huisclos.explain(error) || "L'ajout a échoué.", true);
    }
  });
})();
