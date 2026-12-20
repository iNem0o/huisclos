# Guide de Huisclos

[English version](guide.en.md) · [Présentation](../README.md)

Sommaire : [Installer](#installer) · [Configurer](#configurer) · [Personnes](#personnes) · [Applications et permissions](#applications-et-permissions) · [Accès machines](#accès-machines) · [Sauvegarder, mettre à jour, restaurer](#sauvegarder-mettre-à-jour-restaurer) · [Modèle de sécurité](#modèle-de-sécurité) · [Limites](#limites) · [Dépannage](#dépannage)

La commande `huisclos` affiche ses messages en français, comme les pages du portail. `./huisclos --help` liste toutes les commandes.

## Installer

### Prérequis

- Un serveur linux/amd64 avec Docker, Compose v2 et Python 3.9 ou plus récent. Construire l’image demande aussi Git et Make.
- Un nom de domaine pour la passerelle, avec un enregistrement DNS qui pointe vers le serveur. Toutes les applications partagent ce domaine.
- Les ports 80 et 443 libres et joignables depuis Internet, pour que Caddy obtienne son certificat. Pour un réseau privé, voir [les certificats](#certificats).

### Construire l’image

Il n’existe pas encore d’image publique. Construisez-la depuis les sources, puis gardez une étiquette par commit pour pouvoir revenir en arrière.

```sh
git clone https://github.com/iNem0o/huisclos.git
cd huisclos
make image
docker tag huisclos:local huisclos:$(git rev-parse --short HEAD)
git rev-parse --short HEAD          # l’étiquette à utiliser ci-dessous
```

### Créer l’instance

Gardez l’instance hors des sources. Les commandes suivantes créent `/srv/huisclos`, qui ne doit pas encore exister, et supposent que votre utilisateur peut y écrire.

```sh
cp -r deploy /srv/huisclos
cd /srv/huisclos
cp huisclos.env.example huisclos.env
cp compose.override.example.yaml compose.override.yaml
```

Modifiez `huisclos.env`. Ne mettez pas de commentaire après une valeur.

```sh
HUISCLOS_IMAGE=huisclos:1a2b3c4
HUISCLOS_ALLOW_UNPINNED_IMAGE=1
HUISCLOS_DOMAIN=auth.example.net
HUISCLOS_ACME_EMAIL=you@example.net
HUISCLOS_UPSTREAM=app:8080
HUISCLOS_PERMISSION=app access /
```

L’image est l’étiquette que vous venez de créer. La deuxième ligne, à ajouter, accepte une image locale, qui n’a pas d’empreinte de registre. Le domaine ne peut plus changer ensuite. L’« upstream » est votre application vue depuis le conteneur de la passerelle, et la permission est le droit qui l’ouvre.

`compose.override.yaml` démarre une page de test nommée `app` sur le port 8080. Gardez-la pour le premier essai, puis remplacez-la par votre application.

### Démarrer et enrôler le premier administrateur

```sh
./huisclos init --no-pull
```

Cette commande crée la base et les clés, démarre la passerelle et affiche un lien d’enrôlement pour le compte `admin` (`--admin NOM` choisit un autre nom). `--no-pull` est nécessaire car l’image est locale. La commande peut être relancée si elle s’arrête en route.

Ouvrez le lien sur l’appareil qui portera la passkey, puis validez le compte sur le serveur :

```sh
./huisclos activate admin
```

Connectez-vous sur votre domaine et ajoutez une seconde passkey, indépendante, dans `/_huisclos/account`. Si vous les perdez toutes, seule une personne ayant accès au serveur pourra vous rouvrir l’accès.

## Configurer

| Fichier | Contenu |
| --- | --- |
| `huisclos.env` | réglages de l’instance |
| `compose.override.yaml` | vos applications ou réseaux, s’ils sont dans Docker |
| `routes/site.caddy` | quel chemin mène à quelle application, avec quelle permission |
| `waf/local.conf` | directives Coraza ajoutées après les règles |

Une modification demande un redémarrage, avec une courte interruption. Vérifiez d’abord la configuration :

```sh
dc() { docker compose -p huisclos --env-file huisclos.env -f compose.yaml "$@"; }
dc run --rm --no-deps gateway validate --config /etc/caddy/Caddyfile --adapter caddyfile
./huisclos restart
```

`-p huisclos` correspond à la valeur de `HUISCLOS_INSTANCE`.

### Réglages

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `HUISCLOS_IMAGE` | obligatoire | image à exécuter, désignée par digest sauf si le réglage suivant vaut `1` |
| `HUISCLOS_ALLOW_UNPINNED_IMAGE` | vide | `1` accepte une étiquette locale |
| `HUISCLOS_DOMAIN` | obligatoire | nom public, lié à la base au premier démarrage |
| `HUISCLOS_INSTANCE` | `huisclos` | nom du projet Compose |
| `HUISCLOS_UPSTREAM`, `HUISCLOS_PERMISSION` | vide | application et permission des routes fournies ; définir les deux ou aucune |
| `HUISCLOS_ACME_EMAIL` | vide | contact pour l’autorité de certification |
| `HUISCLOS_ACME_CHALLENGE` | `tls-alpn` | `tls-alpn` (port 443), `http` (port 80) ou `both` |
| `HUISCLOS_TLS_ISSUER` | `acme` | `internal` utilise une autorité privée créée par Caddy |
| `HUISCLOS_PUBLISH_HTTP`, `HUISCLOS_PUBLISH_HTTPS` | `80`, `443` | ports sur l’hôte, sous la forme `[ip:]port` |
| `HUISCLOS_RP_DISPLAY_NAME` | `huisclos` | nom transmis à l’appareil à la création d’une passkey |
| `HUISCLOS_ROUTES_DIR`, `HUISCLOS_SITES_DIR`, `HUISCLOS_WAF_DIR` | `./routes`, `./sites`, `./waf` | répertoires montés dans la passerelle |
| `HUISCLOS_BRAND_DIR` | vide | répertoire de votre logo et de vos couleurs (`brand.json`) |
| `HUISCLOS_TMP_SIZE` | `64m` | mémoire d’inspection des corps, au moins deux fois la plus grande limite de route |
| `HUISCLOS_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARN` ou `ERROR` |
| `HUISCLOS_DATA_VOLUME_NAME` | `huisclos-data` | volume Docker contenant tout l’état ; en choisir un autre pour une seconde instance |
| `HUISCLOS_DATABASE` | `/data/state/access.db` | base active, modifiée par `restore` |

`.env.example` décrit les autres réglages.

### Où tourne l’application

| Emplacement | Que faire | Upstream |
| --- | --- | --- |
| service `app` dans `compose.override.yaml` | rien de plus | `app:8080` |
| un autre projet Compose | rejoindre son réseau, voir ci-dessous | `service:port` |
| l’hôte lui-même | ajouter `extra_hosts: ["host.docker.internal:host-gateway"]` à `gateway` dans l’override | `host.docker.internal:3000` |
| une autre machine | rien de plus | `192.168.1.20:8080` |

```yaml
# compose.override.yaml
services:
  gateway:
    networks: [default, photos]
networks:
  photos:
    external: true
    name: photos_default
```

Ne publiez pas les ports de l’application elle-même. Huisclos ne protège que ce qui passe par lui.

### Certificats

Avec les réglages par défaut, Caddy obtient et renouvelle un certificat Let’s Encrypt. Sur un réseau privé, définissez `HUISCLOS_TLS_ISSUER=internal` et installez le certificat racine sur chaque client, car les navigateurs refusent les passkeys sur une page dont ils n’acceptent pas le certificat :

```sh
dc cp gateway:/data/caddy/pki/authorities/local/root.crt .
```

Le domaine doit rester un nom, pas une adresse IP.

### Derrière un autre proxy

Laissez si possible Huisclos recevoir directement le trafic. Sinon, définissez `HUISCLOS_TOPOLOGY` :

| Valeur | Usage | À définir aussi |
| --- | --- | --- |
| `direct` | défaut, Huisclos termine TLS | |
| `passthrough` | un relais TCP transmet TLS intact et envoie le PROXY protocol | `HUISCLOS_PROXY_PROTOCOL_ALLOW`, adresses du relais en CIDR |
| `edge` | un autre proxy termine TLS et transmet en HTTP vers le port 80 | `HUISCLOS_TRUSTED_PROXIES`, adresses du proxy en CIDR |

Avec `edge`, les certificats clients demandent un second nom, relayé sans terminaison TLS et défini dans `HUISCLOS_MTLS_DOMAIN`.

## Personnes

| Besoin | Commande |
| --- | --- |
| Inviter quelqu’un sur l’application par défaut | `./huisclos invite alice` |
| Inviter quelqu’un sur des applications choisies | `./huisclos invite alice --app wiki --app photos` |
| Envoyer un nouveau lien, qui annule le précédent | `./huisclos invite alice` |
| Lister les personnes, leur état et leurs droits | `./huisclos users` |
| Valider un administrateur enrôlé | `./huisclos activate NOM` |
| Retirer tout accès | `./huisclos disable alice --yes` |
| Reprendre un compte désactivé ou des passkeys perdues | `./huisclos reset alice --yes`, puis `invite` |

Un lien d’invitation sert une seule fois et expire après 24 heures. Quiconque le détient peut s’enrôler : envoyez-le en privé.

Les états d’un compte sont `PRE_AUTH` (invité), `PENDING_ACTIVATION` (administrateur en attente de validation), `ACTIVE` et `DISABLED`.

**Appareil perdu.** Une personne qui possède encore une autre passkey se connecte, retire la passkey perdue dans `/_huisclos/account` et déconnecte ses autres appareils. Sinon, confirmez son identité par un autre canal que la demande elle-même, puis lancez `reset` et `invite`. `reset` révoque les passkeys, sessions, jetons, certificats et webhooks, et conserve les droits sur les applications.

Être administrateur n’ouvre pas de page web d’administration : il n’y en a pas. Les personnes et les applications se gèrent depuis le serveur.

## Applications et permissions

Une permission est un triplet exact : application, action, ressource. Il n’y a pas de joker. La ressource est une étiquette, pas un filtre de chemin : c’est la route qui décide des chemins couverts.

```sh
./huisclos app add wiki             # crée la permission « wiki access / »
./huisclos grant alice wiki
./huisclos revoke alice wiki
./huisclos apps
```

Pour servir plusieurs applications, donnez à chacune un chemin dans `routes/site.caddy` :

```caddyfile
@wiki path /wiki /wiki/*
route @wiki {
	import waf 1048576
	access_guard {
		permission wiki access /
	}
	reverse_proxy wiki:3000
}

# Tout le reste
route {
	import waf 65536
	access_guard {
		permission app access /
		public_paths /healthz
		accept_tokens
		accept_client_certs
	}
	reverse_proxy app:8080
}
```

- N’utilisez que des blocs `route`. Ils sont évalués dans l’ordre d’écriture.
- Commencez chacun par `import waf LIMITE`, la taille maximale d’un corps en octets, suivi de `access_guard`.
- Les chemins sous `/_huisclos/` sont réservés. Une requête sans route correspondante est refusée.
- Le chemin est transmis tel quel : l’application doit accepter un sous-chemin comme `/wiki/`. Celle qui ne le peut pas prend la dernière route.

| Option de `access_guard` | Effet |
| --- | --- |
| `permission APP ACTION RESSOURCE` | droit exigé ; sans lui, toute la route est refusée |
| `public_paths /chemin …` | chemins exacts ouverts à tous, en GET et HEAD seulement |
| `accept_tokens` | accepte aussi les jetons |
| `accept_client_certs` | accepte aussi les certificats clients |
| `accept_webhooks` | accepte aussi les webhooks déclarés |

L’application reçoit `X-Huisclos-Username`, `X-Huisclos-User-Id`, `X-Huisclos-Auth-Method` (`session`, `token`, `mtls` ou `webhook`) et, pour les machines, `X-Huisclos-Credential-Id`. Les copies envoyées par le client sont supprimées, comme les en-têtes d’identité courants tels que `Remote-User`. L’application ne voit jamais les cookies ni le jeton de Huisclos. Ses propres cookies et l’en-tête `Authorization` lui sont transmis.

### Règles du pare-feu

Par défaut, les règles n’autorisent que GET, HEAD, POST et OPTIONS. Une application ou une API qui utilise PUT, PATCH ou DELETE demande ces lignes dans `waf/local.conf`, qui s’applique à toutes les routes :

```
SecRuleRemoveById 911100
SecRule REQUEST_METHOD "!@within GET HEAD POST OPTIONS PUT PATCH DELETE" "id:100100,phase:1,deny,status:403,nolog"
```

Pour savoir quelle règle a bloqué une requête, ajoutez ces lignes le temps de l’essai, redémarrez et lisez `./huisclos logs`. Le journal peut contenir des extraits de données envoyées.

```
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^403$"
SecAuditLogParts AHZ
SecAuditLogFormat JSON
SecAuditLog /dev/stdout
```

## Accès machines

Un accès machine appartient à une personne et ne peut jamais faire plus qu’elle au moment de la requête. Créez-le dans `/_huisclos/account`, avec l’application, l’action et la ressource de la route, par exemple `app`, `access`, `/`. La route doit accepter ce type d’accès. Utilisez un compte séparé pour un service qui doit survivre au départ d’une personne.

**Jeton.** Valable 90 jours par défaut, 365 au plus. Il n’est affiché qu’une fois.

```sh
curl -H "Huisclos-Token: $TOKEN" https://auth.example.net/api/status
```

**Certificat client.** Valable 90 jours par défaut, 397 au plus. Générez la clé sur le client, collez `client.csr` dans la page de compte et enregistrez le certificat et la chaîne obtenus dans `client.pem`.

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout client.key -out client.csr -subj /CN=client
curl --cert client.pem --key client.key https://auth.example.net/api/status
```

**Webhook.** Choisissez GitLab (secret dans `X-Gitlab-Token`) ou GitHub (signature HMAC dans `X-Hub-Signature-256`), la méthode et le chemin exact, puis copiez le secret chez l’émetteur. Le corps est limité à 1 Mio et à la limite de la route. Déclarez l’application avec `./huisclos app add ci`, accordez-la au propriétaire du webhook, et ajoutez une route avant la dernière :

```caddyfile
@hooks path /hooks/deploy
route @hooks {
	import waf 1048576
	access_guard {
		permission ci access /
		accept_webhooks
	}
	reverse_proxy ci:8080
}
```

Un webhook valide peut être rejoué. L’application doit supporter de recevoir deux fois le même envoi.

**Depuis le serveur.** `accessctl`, accessible par `./huisclos ctl`, peut lister, créer et révoquer les accès machines de n’importe qui. `./huisclos ctl users list` donne les identifiants.

```sh
echo '[{"service":"app","action":"access","resource":"/"}]' |
  ./huisclos ctl users create-token --id USER_ID --name ci --audience app --scope - --ttl 720h
./huisclos ctl users tokens --id USER_ID
./huisclos ctl users revoke-token --id USER_ID --token TOKEN_ID
```

## Sauvegarder, mettre à jour, restaurer

### Sauvegarder

```sh
./huisclos backup /srv/backups/huisclos
./huisclos check-backup /srv/backups/huisclos
```

L’archive contient la base, la clé des webhooks et les autorités privées de Caddy. **Traitez-la comme un secret** : chiffrez-la et gardez une copie sur une autre machine. Elle ne contient ni `huisclos.env`, ni `compose.override.yaml`, ni `routes/`, ni `waf/` : sauvegardez-les aussi.

`check-backup` échoue si la dernière archive est illisible, ne correspond pas à l’instance ou a plus de 26 heures. Il ne remplace pas un essai de restauration. Pour une sauvegarde quotidienne avec cron :

```cron
15 3 * * * cd /srv/huisclos && ./huisclos backup /srv/backups/huisclos >/dev/null
```

Chaque sauvegarde laisse aussi une copie dans le volume de données. Sans `--apply`, cette commande montre seulement ce qu’elle supprimerait :

```sh
./huisclos ctl backups prune --keep 7 --older-than-days 30 --apply
```

### Mettre à jour

`./huisclos update` n’accepte qu’une image publiée dans un registre avec un digest, ce qui n’existe pas encore. Avec une image locale, construisez et étiquetez la nouvelle version comme dans [Construire l’image](#construire-limage), puis suivez ces étapes depuis le répertoire de l’instance, avec la fonction `dc` définie dans [Configurer](#configurer) :

```sh
./huisclos backup /srv/backups/huisclos
# Copier ici les nouveaux deploy/huisclos, deploy/compose.yaml et deploy/caddy/.
# Mettre la nouvelle étiquette dans HUISCLOS_IMAGE (huisclos.env).
dc stop gateway
dc run --rm control db migrate --db /data/state/access.db
./huisclos restart
./huisclos status
```

Utilisez la valeur de `HUISCLOS_DATABASE` à la place de `/data/state/access.db` si ce réglage est présent. Vérifiez qu’une connexion autorisée fonctionne et qu’un visiteur inconnu est refusé.

### Restaurer ou revenir en arrière

Si la nouvelle version échoue avant `db migrate`, remettez l’ancienne étiquette et les anciens fichiers, puis lancez `./huisclos restart`. Après une migration qui a changé le schéma, l’ancienne image refuse la base. Remettez l’ancienne étiquette et les anciens fichiers, puis restaurez la sauvegarde :

```sh
./huisclos restore /srv/backups/huisclos/ARCHIVE.tar.gz --yes
```

L’archive est restaurée dans un fichier neuf, et la base actuelle reste en place. **Tous les comptes sont désactivés**, pour qu’un accès retiré depuis la sauvegarde ne revienne pas. Vérifiez les droits de chacun avec `./huisclos users`, puis lancez `reset` et `invite` pour les personnes à reprendre, et `activate` pour les administrateurs. `--reinvite` le fait pour tout le monde et affiche les liens.

Pour changer de serveur, construisez-y la même version, copiez la configuration et l’archive, puis lancez `restore` au lieu de `init`. Le domaine doit rester le même.

## Modèle de sécurité

**Ce qui est vérifié.** Chaque requête protégée est contrôlée dans SQLite : accès valide, compte actif, permission actuelle. Si l’état est illisible, la requête est refusée. Les connexions ouvertes sont revérifiées environ une seconde après un changement, et toutes les 30 secondes pour les expirations.

**Sessions.** Une session dure 30 jours au plus et se termine après 7 jours sans usage. Le cookie est `Secure`, `HttpOnly`, `SameSite=Strict` et limité à l’hôte exact. Ajouter une passkey ou un accès machine exige une vérification par passkey de moins de 5 minutes.

**Secrets.** Les secrets d’invitation, jetons de session, jetons machines et secrets GitLab sont conservés sous forme d’empreintes SHA-256 de valeurs aléatoires de 256 bits. Les secrets GitHub sont chiffrés avec une clé gardée hors de la base.

**Administration.** Il n’y a pas d’interface d’administration sur le réseau. Les commandes passent par un socket Unix dans le conteneur de la passerelle, et les changements sont journalisés (`./huisclos ctl audit list`). Quiconque est root ou peut utiliser Docker sur le serveur contrôle donc l’instance.

**Ce que vous devez garantir.** Les applications ne doivent être joignables que par la passerelle : la confiance dans les en-têtes d’identité en dépend. Huisclos ne gère pas les droits internes d’une application, et le pare-feu ne rend pas sûre une application vulnérable.

## Limites

- Aucune revue de sécurité indépendante. Peu d’appareils réels ont été essayés, et l’accessibilité n’a été testée qu’automatiquement.
- Un processus, une base SQLite, un serveur. Ne partagez pas la base entre plusieurs instances.
- Un domaine par instance. Une session ne vaut pas pour un autre nom d’hôte.
- Les chemins ne peuvent contenir que des lettres sans accent, des chiffres et `-`, `_`, `.`, `~`, `/`. Tout le reste, comme `%20`, `@`, `:`, `+` ou une double barre, reçoit une erreur 400, même pour une personne connectée. Les applications qui placent des noms de fichiers ou ces caractères dans leurs chemins ne fonctionneront pas. Les paramètres de requête ne sont pas concernés.
- Après la connexion, le navigateur va toujours à `/`, pas à la page demandée au départ. Un lien suivi depuis un autre site peut afficher la page de connexion même pendant une session valide.
- La durée des sessions n’est pas réglable.
- HTTP/3 est désactivé. Le pare-feu n’inspecte ni les corps de réponse ni les messages d’un WebSocket ouvert.
- Le pare-feu refuse les requêtes envoyées avec `Expect: 100-continue`, que curl peut ajouter aux gros envois en HTTP/1.1.
- Retirer un accès n’annule pas une requête déjà acceptée.
- Huisclos peut refuser une passkey synchronisée, mais pas la supprimer du compte Apple ou Google qui la conserve.
- La clé des webhooks ne peut pas être renouvelée sans recréer les webhooks GitHub.

## Dépannage

Commencez par `./huisclos status` et `./huisclos logs`. Par défaut, les journaux ne contiennent ni les requêtes ni les décisions du pare-feu.

| Symptôme | Cause probable |
| --- | --- |
| Le navigateur signale une erreur de certificat après `init` | Le certificat n’est pas prêt. `init` ne le vérifie pas. Contrôlez le DNS et le port 443, puis lisez les journaux. |
| `400 invalid request path` | Caractère non accepté dans les chemins, voir [Limites](#limites). |
| `401 authentication required` | Pas de session, pas de route correspondante, ou route sans ce type d’accès. |
| `403 access denied` | L’appelant est connu mais n’a pas la permission. Comparez `./huisclos users` et la route. |
| `403` avec une page vide | Bloqué par le pare-feu, voir [Règles du pare-feu](#règles-du-pare-feu). |
| `413` | Corps plus grand que la limite `import waf` de la route. |
| `429` sur la page de connexion | Plus de 60 tentatives par minute depuis une même adresse. |
| `502` | La passerelle ne joint pas l’application : upstream, réseau ou port incorrect. |
| `503 access service unavailable` | La base n’a pas pu être lue. Lisez les journaux. |
| La passerelle ne démarre plus après un changement de domaine | Le domaine est lié à la base. Remettez l’ancien, ou créez une nouvelle instance. |
| La passerelle ne démarre plus après un changement d’image | Schéma non migré, ou plus récent que l’image, voir [Mettre à jour](#mettre-à-jour). |

Pour toute autre question, ouvrez une [issue](https://github.com/iNem0o/huisclos/issues/new/choose) sans secret ni journal brut. Les vulnérabilités suivent [SECURITY.md](../SECURITY.md).
