"use strict";
(() => {
  const output = document.getElementById("status");
  const list = document.getElementById("keys");
  const date = (value) => value ? new Date(value).toLocaleString("fr-FR") : "jamais";

  const reauthenticate = async () => {
    const options = await huisclos.api("reauth/begin", {});
    const credential = await navigator.credentials.get({ publicKey: huisclos.requestOptions(options) });
    await huisclos.api("reauth/finish", { credential: huisclos.credentialJSON(credential) });
  };
  // Sensitive actions need a WebAuthn proof younger than five minutes.
  const sensitive = async (action) => {
    try {
      return await action();
    } catch (error) {
      if (error.code !== "reauthentication_required") { throw error; }
      huisclos.status(output, "Confirmez avec votre passkey ou touchez votre clé de sécurité…");
      await reauthenticate();
      return action();
    }
  };

  const render = (account) => {
    document.getElementById("who").textContent = (account.display_name || account.username) + " (" + account.username + ")";
    document.getElementById("second-means").hidden = !account.second_means_required;
    const others = account.other_sessions || 0;
    document.getElementById("sessions-summary").textContent = others === 0
      ? "Aucune autre session ouverte."
      : others + (others === 1 ? " autre session ouverte" : " autres sessions ouvertes") + " sur d'autres navigateurs ou appareils.";
    document.getElementById("sessions-close").hidden = others === 0;
    list.replaceChildren();
    account.credentials.filter((key) => key.state === "ACTIVE").forEach((key) => {
      const item = document.createElement("li");
      const label = document.createElement("span");
      label.textContent = key.name + " — créée le " + date(key.created_at) + ", dernière utilisation : " + date(key.last_used_at);
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "secondary small";
      remove.textContent = "Retirer";
      remove.setAttribute("aria-label", "Retirer la passkey " + key.name);
      remove.addEventListener("click", async () => {
        try {
          await sensitive(() => huisclos.api("keys/revoke", { credential_id: key.id }));
          huisclos.status(output, "Passkey retirée.");
          await load();
        } catch (error) {
          huisclos.status(output, huisclos.explain(error), true);
        }
      });
      item.append(label, remove);
      list.append(item);
    });
  };

  // A newly displayed result is announced in the status region (without the
  // secret) and receives the focus, so that keyboard and screen reader users
  // land on it instead of staying on the button that produced it.
  const reveal = (box, announcement) => {
    box.hidden = false;
    box.tabIndex = -1;
    huisclos.status(output, announcement);
    box.focus();
  };
  const showSecret = (secret) => {
    const box = document.getElementById("token-secret");
    box.textContent = "Copiez ce token maintenant, il ne sera plus affiché : " + secret;
    reveal(box, "Token créé : copiez-le maintenant, il ne sera plus affiché.");
  };
  const renderTokens = (items) => {
    const tokens = document.getElementById("tokens");
    tokens.replaceChildren();
    items.filter((token) => token.state === "ACTIVE").forEach((token) => {
      const item = document.createElement("li");
      const label = document.createElement("span");
      const scope = token.scope.map((p) => p.action + " " + p.resource).join(", ");
      label.textContent = token.name + " — " + token.audience + " (" + scope + "), expire le " + date(token.expires_at) +
        ", dernière utilisation : " + date(token.last_used_at);
      const actions = document.createElement("span");
      const action = (text, path, body, done) => {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "secondary small";
        button.textContent = text;
        button.setAttribute("aria-label", text + " le token " + token.name);
        button.addEventListener("click", async () => {
          try {
            const result = await sensitive(() => huisclos.api(path, body));
            done(result);
            await loadTokens();
      await loadMachines();
          } catch (error) {
            huisclos.status(output, huisclos.explain(error), true);
          }
        });
        return button;
      };
      actions.append(
        action("Renouveler", "tokens/rotate", { id: token.id, grace_seconds: 0 }, (r) => showSecret(r.secret)),
        action("Révoquer", "tokens/revoke", { id: token.id }, () => huisclos.status(output, "Token révoqué.")));
      item.append(label, actions);
      tokens.append(item);
    });
  };
  const loadTokens = async () => renderTokens((await huisclos.read("tokens")).items);
  const loadMachines = async () => {
    const data = await huisclos.read("machines");
    const list = document.getElementById("machines");
    list.replaceChildren();
    const entries = data.certificates.filter((c) => c.state === "ACTIVE").map((c) => ({ kind: "certificate", id: c.id,
      text: "Certificat " + c.name + " (" + c.subject + "), expire le " + date(c.expires_at) + ", dernière utilisation : " + date(c.last_used_at) }))
      .concat(data.webhooks.filter((h) => h.state === "ACTIVE").map((h) => ({ kind: "webhook", id: h.id,
        text: "Webhook " + h.name + " — " + h.provider + " " + h.method + " " + h.path + ", dernière utilisation : " + date(h.last_used_at) })));
    entries.forEach((entry) => {
      const item = document.createElement("li");
      const label = document.createElement("span");
      label.textContent = entry.text;
      const button = document.createElement("button");
      button.type = "button";
      button.className = "secondary small";
      button.textContent = "Révoquer";
      button.addEventListener("click", async () => {
        try {
          await sensitive(() => huisclos.api("machines/revoke", { kind: entry.kind, id: entry.id }));
          huisclos.status(output, "Révoqué.");
          await loadMachines();
        } catch (error) {
          huisclos.status(output, huisclos.explain(error), true);
        }
      });
      item.append(label, button);
      list.append(item);
    });
  };
  document.getElementById("token-create").addEventListener("click", async () => {
    const service = document.getElementById("token-service").value.trim();
    const body = {
      name: document.getElementById("token-name").value.trim(), audience: service,
      scope: [{ service, action: document.getElementById("token-action").value.trim(),
        resource: document.getElementById("token-resource").value.trim() }],
      ttl_days: Number(document.getElementById("token-days").value),
    };
    try {
      const result = await sensitive(() => huisclos.api("tokens/create", body));
      showSecret(result.secret);
      await loadTokens();
    } catch (error) {
      huisclos.status(output, huisclos.explain(error), true);
    }
  });

  const permissionFrom = (prefix) => {
    const service = document.getElementById(prefix + "-service").value.trim();
    return { service, scope: [{ service, action: document.getElementById(prefix + "-action").value.trim(),
      resource: document.getElementById(prefix + "-resource").value.trim() }] };
  };
  // The line breaks of a PEM block can read as shell commands to the WAF: send
  // the same DER as one base64url string, like the native-client enrollment.
  const derFromPEM = (pem) => {
    const match = /-----BEGIN CERTIFICATE REQUEST-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE REQUEST-----$/.exec(pem.trim());
    return match && match[1].replace(/[\s=]/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  };
  document.getElementById("cert-create").addEventListener("click", async () => {
    const permission = permissionFrom("cert");
    const csr = derFromPEM(document.getElementById("cert-csr").value);
    if (!csr) {
      huisclos.status(output, "Collez une demande de certificat au format PEM (BEGIN CERTIFICATE REQUEST).", true);
      return;
    }
    const body = { name: document.getElementById("cert-name").value.trim(), audience: permission.service,
      scope: permission.scope, csr,
      ttl_days: Number(document.getElementById("cert-days").value) };
    try {
      const result = await sensitive(() => huisclos.api("machines/certificate", body));
      const box = document.getElementById("cert-result");
      box.value = result.certificate_pem + result.chain_pem;
      document.getElementById("cert-result-label").hidden = false;
      reveal(box, "Certificat émis, valable jusqu'au " + date(result.certificate.expires_at) + ".");
      await loadMachines();
    } catch (error) {
      huisclos.status(output, huisclos.explain(error), true);
    }
  });
  document.getElementById("hook-create").addEventListener("click", async () => {
    const service = document.getElementById("hook-service").value.trim();
    const body = { name: document.getElementById("hook-name").value.trim(), audience: service,
      provider: document.getElementById("hook-provider").value, method: document.getElementById("hook-method").value,
      path: document.getElementById("hook-path").value.trim() };
    try {
      const result = await sensitive(() => huisclos.api("machines/webhook", body));
      const box = document.getElementById("hook-secret");
      box.textContent = "Copiez ce secret maintenant dans le fournisseur, il ne sera plus affiché : " + result.secret;
      reveal(box, "Webhook déclaré : copiez son secret maintenant, il ne sera plus affiché.");
      await loadMachines();
    } catch (error) {
      huisclos.status(output, huisclos.explain(error), true);
    }
  });

  // QR code drawn as SVG from the server's module matrix (no external script,
  // no data: image, compatible with the strict CSP).
  const drawQR = (container, qr) => {
    const ns = "http://www.w3.org/2000/svg";
    const quiet = 4;
    const size = qr.size + 2 * quiet;
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 " + size + " " + size);
    svg.setAttribute("shape-rendering", "crispEdges");
    const background = document.createElementNS(ns, "rect");
    background.setAttribute("width", size);
    background.setAttribute("height", size);
    background.setAttribute("fill", "#fff");
    svg.append(background);
    let path = "";
    qr.rows.forEach((row, y) => {
      for (let x = 0; x < row.length; x++) {
        if (row[x] === "1") path += "M" + (x + quiet) + " " + (y + quiet) + "h1v1h-1z";
      }
    });
    const modules = document.createElementNS(ns, "path");
    modules.setAttribute("d", path);
    modules.setAttribute("fill", "#000");
    svg.append(modules);
    container.replaceChildren(svg);
  };
  let devicePoll = null;
  document.getElementById("device-begin").addEventListener("click", async () => {
    try {
      const before = (await huisclos.read("account")).credentials.filter((key) => key.state === "ACTIVE").length;
      const result = await sensitive(() => huisclos.api("device/begin", {}));
      drawQR(document.getElementById("device-qr"), result.qr);
      const link = document.getElementById("device-link");
      link.href = result.link;
      reveal(document.getElementById("device"), "QR code affiché : scannez-le avec l'appareil photo du téléphone, ou ouvrez le lien d'ajout sur le téléphone.");
      const expires = new Date(result.expires_at);
      window.clearInterval(devicePoll);
      devicePoll = window.setInterval(async () => {
        const left = Math.max(0, Math.round((expires - Date.now()) / 1000));
        document.getElementById("device-expiry").textContent = "(expire dans " + Math.floor(left / 60) + " min " + (left % 60) + " s)";
        if (left === 0) {
          window.clearInterval(devicePoll);
          document.getElementById("device").hidden = true;
          huisclos.status(output, "Le QR code a expiré ; affichez-en un nouveau si besoin.");
          return;
        }
        if (left % 3 === 0) {
          const account = await huisclos.read("account");
          if (account.credentials.filter((key) => key.state === "ACTIVE").length > before) {
            window.clearInterval(devicePoll);
            document.getElementById("device").hidden = true;
            huisclos.status(output, "Téléphone ajouté.");
            render(account);
          }
        }
      }, 1000);
    } catch (error) {
      huisclos.status(output, huisclos.explain(error), true);
    }
  });

  const load = async () => {
    try {
      render(await huisclos.read("account"));
      await loadTokens();
      await loadMachines();
    } catch (error) {
      if (error.status === 401) { window.location.assign("/_huisclos/login"); return; }
      huisclos.status(output, huisclos.explain(error), true);
    }
  };

  document.getElementById("add").addEventListener("click", async () => {
    try {
      await sensitive(async () => {
        const options = await huisclos.api("keys/begin", {});
        const credential = await navigator.credentials.create({ publicKey: huisclos.creationOptions(options) });
        return huisclos.api("keys/finish", { credential: huisclos.credentialJSON(credential), name: document.getElementById("name").value });
      });
      huisclos.status(output, "Passkey ajoutée.");
      await load();
    } catch (error) {
      huisclos.status(output, huisclos.explain(error), true);
    }
  });
  document.getElementById("sessions-close").addEventListener("click", async () => {
    try {
      const result = await sensitive(() => huisclos.api("sessions/revoke-others", {}));
      await load();
      // The button disappears once no other session remains: move the focus
      // to the summary so keyboard and screen reader users are not lost.
      reveal(document.getElementById("sessions-summary"),
        result.closed === 1 ? "1 session fermée." : result.closed + " sessions fermées.");
    } catch (error) {
      huisclos.status(output, huisclos.explain(error), true);
    }
  });
  document.getElementById("logout").addEventListener("click", async () => {
    try {
      await huisclos.api("logout", {});
      window.location.assign("/_huisclos/login");
    } catch (error) {
      huisclos.status(output, huisclos.explain(error), true);
    }
  });
  load();
})();
