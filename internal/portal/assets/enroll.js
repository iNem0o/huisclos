"use strict";
(() => {
  const secret = window.location.hash.slice(1);
  // Remove the invitation secret from the address bar and history at once.
  window.history.replaceState(null, "", window.location.pathname);
  const button = document.getElementById("enroll");
  const output = document.getElementById("status");
  if (!secret) {
    button.disabled = true;
    huisclos.status(output, "Ce lien d'enrôlement est incomplet.", true);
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
      const options = await huisclos.api("enroll/begin", { secret });
      const credential = await navigator.credentials.create({ publicKey: huisclos.creationOptions(options) });
      const result = await huisclos.api("enroll/finish", {
        credential: huisclos.credentialJSON(credential),
        name: document.getElementById("name").value,
      });
      if (result.state === "ACTIVE") {
        huisclos.status(output, "Passkey enregistrée. Votre compte est actif ; redirection vers la connexion…");
        window.setTimeout(() => window.location.assign("/_huisclos/login"), 1500);
      } else {
        huisclos.status(output, "Passkey enregistrée. Un administrateur doit encore activer votre compte.");
      }
    } catch (error) {
      button.disabled = false;
      button.focus(); // disabling the button during the ceremony dropped the keyboard focus
      huisclos.status(output, huisclos.explain(error) || "L'enrôlement a échoué.", true);
    }
  });
})();
