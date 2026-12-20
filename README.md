<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/huisclos-horizontal-light.svg">
  <img src="docs/brand/huisclos-horizontal-dark.svg" alt="Huisclos" width="300">
</picture>

# Un seul point d’entrée pour vos applications web

[English version](README.en.md) · [Guide](docs/guide.md) · [Sécurité](SECURITY.md) · [Contribuer](CONTRIBUTING.md)

Huisclos est une passerelle open source à héberger sur votre serveur. Elle décide qui peut atteindre chacune de vos applications, personne ou machine.

C’est une version de [Caddy](https://caddyserver.com) avec contrôle d’accès intégré. Huisclos se place devant des applications web privées et ne laisse passer une requête que si l’appelant est connu et possède le droit exigé par la route. Les personnes se connectent avec des passkeys. Les scripts et services utilisent des jetons, des certificats clients ou des webhooks signés. L’état est conservé dans SQLite, et le pare-feu applicatif [Coraza](https://coraza.io) inspecte les requêtes avec les règles OWASP Core Rule Set.

Il s’adresse à quelqu’un qui héberge quelques applications sur un serveur Linux et veut une connexion unique devant elles, sans exploiter un fournisseur d’identité séparé. Ce n’est pas un serveur SSO ou OIDC.

## État du projet

C’est un jeune projet personnel, avant sa première version.

- Il n’existe encore ni version signée ni image publique. Pour l’installer, il faut construire l’image depuis les sources.
- Aucune revue de sécurité indépendante n’a été faite. Utilisez-le pour des essais, pas comme seule protection de données sensibles.
- Il fonctionne en instance unique sur linux/amd64, sans haute disponibilité.
- Les pages de connexion et la commande `huisclos` sont uniquement en français.

Lisez les [limites](docs/guide.md#limites) avant d’exposer quoi que ce soit.

## Fonctionnement

```text
   navigateur · script · émetteur de webhook
                │ HTTPS
                ▼
┌─ Huisclos, un seul processus Caddy ─────────────────────┐
│ 1. TLS           certificat obtenu par ACME             │
│ 2. Coraza        filtre les attaques connues            │
│ 3. access_guard  qui appelle ? le droit est-il accordé ?│◄──► SQLite
│ 4. reverse_proxy ajoute les en-têtes X-Huisclos-*       │
└───────────────┬─────────────────────────────────────────┘
                │ réseau privé
                ▼
         votre application
```

Chaque route du Caddyfile nomme une permission, par exemple `wiki access /`. `access_guard` identifie l’appelant, puis vérifie cette permission dans SQLite à chaque requête. Tout ce qui n’a pas de route correspondante ou d’identité valide est refusé. L’application peut lire le nom de la personne dans les en-têtes, ou garder sa propre connexion.

## Fonctions

- Connexion par passkey avec vérification de l’utilisateur, sans mot de passe. Liens d’invitation à usage unique, valables 24 heures.
- Une permission par application, accordée ou retirée en ligne de commande.
- Jetons, certificats clients (mTLS) et webhooks GitLab ou GitHub, limités aux droits de leur propriétaire.
- Une page de compte où chacun gère ses passkeys, ses sessions et ses accès machines.
- Fermeture rapide des connexions WebSocket et des flux ouverts après un retrait d’accès.
- Une seule commande pour installer, inviter, sauvegarder et restaurer.

## Démarrage rapide

Il faut un serveur linux/amd64 avec Docker, Compose v2, Python 3.9 ou plus récent, Git et Make, ainsi qu’un nom de domaine qui pointe vers lui, ports 80 et 443 ouverts.

```sh
git clone https://github.com/iNem0o/huisclos.git
cd huisclos
make image                          # construit huisclos:local
cp -r deploy ../huisclos-instance
cd ../huisclos-instance
cp huisclos.env.example huisclos.env
cp compose.override.example.yaml compose.override.yaml   # petite application de test
```

Dans `huisclos.env`, définissez ces valeurs (la deuxième ligne est à ajouter) :

```sh
HUISCLOS_IMAGE=huisclos:local
HUISCLOS_ALLOW_UNPINNED_IMAGE=1
HUISCLOS_DOMAIN=auth.example.net
HUISCLOS_ACME_EMAIL=you@example.net
```

Démarrez ensuite la passerelle, ouvrez le lien affiché sur l’appareil qui portera votre passkey, puis activez le compte :

```sh
./huisclos init --no-pull
./huisclos activate admin
```

Votre domaine demande maintenant la passkey avant d’afficher l’application de test. Le [guide](docs/guide.md) décrit la suite : vos applications, les autres personnes, les accès machines, les sauvegardes et les mises à jour.

## Compiler et tester

La version exacte de Go est dans `go.mod`. Celles de Caddy, de Coraza, des règles et des images de construction sont dans `versions.json`.

```sh
make verify     # go mod verify, go vet, go test
make build      # dist/caddy et dist/accessctl
```

## Licence

[Apache-2.0](LICENSE). Voir aussi [NOTICE](NOTICE) et les [licences des dépendances Go](third-party/index.json).
