"use strict";
(() => {
  const button = document.getElementById("login");
  const output = document.getElementById("status");
  if (!window.PublicKeyCredential) {
    button.disabled = true;
    huisclos.status(output, "Ce navigateur ne prend pas en charge les passkeys.", true);
    return;
  }
  button.addEventListener("click", async () => {
    button.disabled = true;
    huisclos.status(output, "Suivez les instructions de votre appareil ; avec une clé de sécurité, touchez-la…");
    try {
      const options = await huisclos.api("login/begin", {});
      const credential = await navigator.credentials.get({ publicKey: huisclos.requestOptions(options) });
      await huisclos.api("login/finish", { credential: huisclos.credentialJSON(credential) });
      huisclos.status(output, "Connexion réussie.");
      window.location.assign("/");
    } catch (error) {
      button.disabled = false;
      button.focus(); // disabling the button during the ceremony dropped the keyboard focus
      huisclos.status(output, huisclos.explain(error) || "La connexion a échoué.", true);
    }
  });
})();
