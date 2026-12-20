# Huisclos guide

[Version française](guide.fr.md) · [Overview](../README.md)

Contents: [Install](#install) · [Configure](#configure) · [People](#people) · [Applications and permissions](#applications-and-permissions) · [Machine credentials](#machine-credentials) · [Backup, update, restore](#backup-update-restore) · [Security model](#security-model) · [Limitations](#limitations) · [Troubleshooting](#troubleshooting)

The `huisclos` command prints its messages in French, and the portal pages are in French too. `./huisclos --help` lists every command.

## Install

### Requirements

- A linux/amd64 server with Docker, Compose v2 and Python 3.9 or later. Building the image also needs Git and Make.
- A domain name for the gateway, with a DNS record pointing to the server. All applications share this domain.
- Ports 80 and 443 free and reachable from the Internet, so that Caddy can obtain its certificate. For a private network, see [certificates](#certificates).

### Build the image

No public image exists yet. Build it from the sources, then keep a tag for each commit so that you can go back.

```sh
git clone https://github.com/iNem0o/huisclos.git
cd huisclos
make image
docker tag huisclos:local huisclos:$(git rev-parse --short HEAD)
git rev-parse --short HEAD          # the tag to use below
```

### Create the instance

Keep the instance outside the source tree. The commands below create `/srv/huisclos`, which must not exist yet, and assume that your user can write there.

```sh
cp -r deploy /srv/huisclos
cd /srv/huisclos
cp huisclos.env.example huisclos.env
cp compose.override.example.yaml compose.override.yaml
```

Edit `huisclos.env`. Do not put comments after a value.

```sh
HUISCLOS_IMAGE=huisclos:1a2b3c4
HUISCLOS_ALLOW_UNPINNED_IMAGE=1
HUISCLOS_DOMAIN=auth.example.net
HUISCLOS_ACME_EMAIL=you@example.net
HUISCLOS_UPSTREAM=app:8080
HUISCLOS_PERMISSION=app access /
```

The image is the tag you just created. The second line, to be added, accepts a local image, which has no registry digest. The domain cannot be changed later. The upstream is your application as seen from the gateway container, and the permission is the right that opens it.

`compose.override.yaml` starts a test page named `app` on port 8080. Keep it for the first trial, then replace it with your application.

### Start and enrol the first administrator

```sh
./huisclos init --no-pull
```

This creates the database and the keys, starts the gateway and prints an enrolment link for the account `admin` (`--admin NAME` chooses another name). `--no-pull` is needed because the image is local. The command can be run again if it stops half way.

Open the link on the device that will hold the passkey, then approve the account on the server:

```sh
./huisclos activate admin
```

Sign in on your domain and add a second, independent passkey at `/_huisclos/account`. If you lose all of them, only someone with access to the server can let you back in.

## Configure

| File | Content |
| --- | --- |
| `huisclos.env` | settings of the instance |
| `compose.override.yaml` | your applications or networks, if they run in Docker |
| `routes/site.caddy` | which path leads to which application, with which permission |
| `waf/local.conf` | Coraza directives added after the rule set |

Changes need a restart, which interrupts the service for a moment. Check the configuration first:

```sh
dc() { docker compose -p huisclos --env-file huisclos.env -f compose.yaml "$@"; }
dc run --rm --no-deps gateway validate --config /etc/caddy/Caddyfile --adapter caddyfile
./huisclos restart
```

`-p huisclos` is the value of `HUISCLOS_INSTANCE`.

### Settings

| Variable | Default | Purpose |
| --- | --- | --- |
| `HUISCLOS_IMAGE` | required | image to run, pinned by digest unless the next setting is `1` |
| `HUISCLOS_ALLOW_UNPINNED_IMAGE` | empty | `1` accepts a local tag |
| `HUISCLOS_DOMAIN` | required | public name, bound to the database at first start |
| `HUISCLOS_INSTANCE` | `huisclos` | Compose project name |
| `HUISCLOS_UPSTREAM`, `HUISCLOS_PERMISSION` | empty | application and permission of the supplied routes; set both or neither |
| `HUISCLOS_ACME_EMAIL` | empty | contact for the certificate authority |
| `HUISCLOS_ACME_CHALLENGE` | `tls-alpn` | `tls-alpn` (port 443), `http` (port 80) or `both` |
| `HUISCLOS_TLS_ISSUER` | `acme` | `internal` uses a private authority created by Caddy |
| `HUISCLOS_PUBLISH_HTTP`, `HUISCLOS_PUBLISH_HTTPS` | `80`, `443` | ports on the host, as `[ip:]port` |
| `HUISCLOS_RP_DISPLAY_NAME` | `huisclos` | name sent to the device when a passkey is created |
| `HUISCLOS_ROUTES_DIR`, `HUISCLOS_SITES_DIR`, `HUISCLOS_WAF_DIR` | `./routes`, `./sites`, `./waf` | directories mounted into the gateway |
| `HUISCLOS_BRAND_DIR` | empty | directory holding your logo and colours (`brand.json`) |
| `HUISCLOS_TMP_SIZE` | `64m` | memory for inspecting bodies, at least twice the largest route limit |
| `HUISCLOS_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARN` or `ERROR` |
| `HUISCLOS_DATA_VOLUME_NAME` | `huisclos-data` | Docker volume holding all state; choose another for a second instance |
| `HUISCLOS_DATABASE` | `/data/state/access.db` | active database, changed by `restore` |

`.env.example` describes the remaining settings.

### Where the application runs

| Location | What to do | Upstream |
| --- | --- | --- |
| service `app` in `compose.override.yaml` | nothing more | `app:8080` |
| another Compose project | join its network, see below | `service:port` |
| the host itself | add `extra_hosts: ["host.docker.internal:host-gateway"]` to `gateway` in the override | `host.docker.internal:3000` |
| another machine | nothing more | `192.168.1.20:8080` |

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

Do not publish the application's own ports. Huisclos protects only what passes through it.

### Certificates

With the default settings, Caddy obtains and renews a Let's Encrypt certificate. On a private network, set `HUISCLOS_TLS_ISSUER=internal` and install the root certificate on every client, because browsers refuse passkeys on a page whose certificate they do not trust:

```sh
dc cp gateway:/data/caddy/pki/authorities/local/root.crt .
```

The domain must still be a name, not an IP address.

### Behind another proxy

Let Huisclos receive traffic directly if you can. Otherwise set `HUISCLOS_TOPOLOGY`:

| Value | Use | Also set |
| --- | --- | --- |
| `direct` | default, Huisclos terminates TLS | |
| `passthrough` | a TCP relay forwards TLS untouched and sends the PROXY protocol | `HUISCLOS_PROXY_PROTOCOL_ALLOW`, relay addresses in CIDR form |
| `edge` | another proxy terminates TLS and forwards HTTP to port 80 | `HUISCLOS_TRUSTED_PROXIES`, proxy addresses in CIDR form |

With `edge`, client certificates need a second name that is passed through without TLS termination, set in `HUISCLOS_MTLS_DOMAIN`.

## People

| Task | Command |
| --- | --- |
| Invite someone to the default application | `./huisclos invite alice` |
| Invite someone to chosen applications | `./huisclos invite alice --app wiki --app photos` |
| Send a new link, which cancels the previous one | `./huisclos invite alice` |
| List people, their state and their rights | `./huisclos users` |
| Approve an administrator who has enrolled | `./huisclos activate NAME` |
| Remove all access | `./huisclos disable alice --yes` |
| Bring back a disabled account, or replace lost passkeys | `./huisclos reset alice --yes`, then `invite` |

An invitation link works once and expires after 24 hours. Anyone holding it can enrol, so send it privately.

Account states are `PRE_AUTH` (invited), `PENDING_ACTIVATION` (an administrator waiting for approval), `ACTIVE` and `DISABLED`.

**Lost device.** Someone who still has another passkey signs in, removes the lost one from `/_huisclos/account` and signs out other devices. Otherwise, confirm their identity through a channel other than the request itself, then run `reset` and `invite`. `reset` revokes all passkeys, sessions, tokens, certificates and webhooks, and keeps application rights.

Being an administrator does not open a web administration page: there is none. People and applications are managed from the server.

## Applications and permissions

A permission is an exact triple: application, action, resource. There are no wildcards. The resource is a label, not a path filter: the route decides which paths are covered.

```sh
./huisclos app add wiki             # creates the permission "wiki access /"
./huisclos grant alice wiki
./huisclos revoke alice wiki
./huisclos apps
```

To serve several applications, give each one a path in `routes/site.caddy`:

```caddyfile
@wiki path /wiki /wiki/*
route @wiki {
	import waf 1048576
	access_guard {
		permission wiki access /
	}
	reverse_proxy wiki:3000
}

# Everything else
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

- Use only `route` blocks. They are evaluated in the order written.
- Start each one with `import waf LIMIT`, the largest accepted body in bytes, followed by `access_guard`.
- Paths under `/_huisclos/` are reserved. A request that matches no route is refused.
- The path is passed on unchanged, so the application must support a sub-path such as `/wiki/`. One that cannot takes the last route.

| Option of `access_guard` | Effect |
| --- | --- |
| `permission APP ACTION RESOURCE` | right required; without it, everything on the route is refused |
| `public_paths /path …` | exact paths open to anyone, for GET and HEAD only |
| `accept_tokens` | also accepts tokens |
| `accept_client_certs` | also accepts client certificates |
| `accept_webhooks` | also accepts registered webhooks |

The application receives `X-Huisclos-Username`, `X-Huisclos-User-Id`, `X-Huisclos-Auth-Method` (`session`, `token`, `mtls` or `webhook`) and, for machines, `X-Huisclos-Credential-Id`. Copies sent by the client are removed, as are common identity headers such as `Remote-User`. The application never sees the Huisclos cookies or token. Its own cookies and `Authorization` header pass through.

### Firewall rules

The rule set allows only GET, HEAD, POST and OPTIONS by default. An application or API that uses PUT, PATCH or DELETE needs this in `waf/local.conf`, which applies to all routes:

```
SecRuleRemoveById 911100
SecRule REQUEST_METHOD "!@within GET HEAD POST OPTIONS PUT PATCH DELETE" "id:100100,phase:1,deny,status:403,nolog"
```

To find which rule blocked a request, add these lines for the duration of the test, restart and read `./huisclos logs`. The log can contain parts of submitted data.

```
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^403$"
SecAuditLogParts AHZ
SecAuditLogFormat JSON
SecAuditLog /dev/stdout
```

## Machine credentials

A credential belongs to a person and can never do more than that person can at the moment of the request. Create it at `/_huisclos/account`, with the application, action and resource of the route, for example `app`, `access`, `/`. The route must accept that kind of credential. Use a separate account for a service that must outlive someone's access.

**Token.** Valid for 90 days by default, 365 at most. It is shown once.

```sh
curl -H "Huisclos-Token: $TOKEN" https://auth.example.net/api/status
```

**Client certificate.** Valid for 90 days by default, 397 at most. Generate the key on the client, paste `client.csr` into the account page and save the returned certificate and chain as `client.pem`.

```sh
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout client.key -out client.csr -subj /CN=client
curl --cert client.pem --key client.key https://auth.example.net/api/status
```

**Webhook.** Choose GitLab (secret in `X-Gitlab-Token`) or GitHub (HMAC signature in `X-Hub-Signature-256`), the method and the exact path, then copy the secret into the sender. The body is limited to 1 MiB and to the limit of the route. Declare the application with `./huisclos app add ci`, grant it to the owner of the webhook, and add a route before the last one:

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

A valid webhook can be replayed. The application must tolerate receiving the same delivery twice.

**From the server.** `accessctl`, reached through `./huisclos ctl`, can list, create and revoke the credentials of anyone. `./huisclos ctl users list` gives the identifiers.

```sh
echo '[{"service":"app","action":"access","resource":"/"}]' |
  ./huisclos ctl users create-token --id USER_ID --name ci --audience app --scope - --ttl 720h
./huisclos ctl users tokens --id USER_ID
./huisclos ctl users revoke-token --id USER_ID --token TOKEN_ID
```

## Backup, update, restore

### Back up

```sh
./huisclos backup /srv/backups/huisclos
./huisclos check-backup /srv/backups/huisclos
```

The archive contains the database, the webhook key and Caddy's private authorities. **Treat it as a secret**: encrypt it and keep a copy on another machine. It does not contain `huisclos.env`, `compose.override.yaml`, `routes/` or `waf/`, so save those too.

`check-backup` fails if the latest archive is unreadable, does not match the instance or is more than 26 hours old. It does not replace a restore test. For a daily backup with cron:

```cron
15 3 * * * cd /srv/huisclos && ./huisclos backup /srv/backups/huisclos >/dev/null
```

Each backup also leaves a copy in the data volume. Without `--apply`, this command only shows what it would delete:

```sh
./huisclos ctl backups prune --keep 7 --older-than-days 30 --apply
```

### Update

`./huisclos update` accepts only an image published in a registry with a digest, which does not exist yet. With a local image, build and tag the new version as in [Build the image](#build-the-image), then run these steps from the instance directory, with the `dc` function defined in [Configure](#configure):

```sh
./huisclos backup /srv/backups/huisclos
# Copy the new deploy/huisclos, deploy/compose.yaml and deploy/caddy/ here.
# Set HUISCLOS_IMAGE to the new tag in huisclos.env.
dc stop gateway
dc run --rm control db migrate --db /data/state/access.db
./huisclos restart
./huisclos status
```

Use the value of `HUISCLOS_DATABASE` instead of `/data/state/access.db` if that setting is present. Check that a permitted sign-in works and that an unknown visitor is refused.

### Restore or roll back

If the new version fails before `db migrate`, put back the old tag and the old files, then run `./huisclos restart`. After a migration that changed the schema, the old image refuses the database. Put back the old tag and files, then restore the backup:

```sh
./huisclos restore /srv/backups/huisclos/ARCHIVE.tar.gz --yes
```

The archive is restored into a new file, and the current database is left in place. **Every account is disabled**, so that access removed since the backup does not come back. Check each person's rights with `./huisclos users`, then run `reset` and `invite` for those who should return, and `activate` for administrators. `--reinvite` does this for everyone and prints the links.

To move to another server, build the same version there, copy the configuration and the archive, then run `restore` instead of `init`. The domain must stay the same.

## Security model

**What is checked.** Every protected request is checked against SQLite: valid credential, active account, current permission. If the state cannot be read, the request is refused. Open connections are checked again within about a second of a change, and every 30 seconds for expiry.

**Sessions.** A session lasts 30 days at most and ends after 7 days without use. The cookie is `Secure`, `HttpOnly`, `SameSite=Strict` and limited to the exact host. Adding a passkey or a machine credential requires a passkey check less than 5 minutes old.

**Secrets.** Invitation secrets, session tokens, machine tokens and GitLab secrets are stored as SHA-256 hashes of random 256-bit values. GitHub secrets are encrypted with a key kept outside the database.

**Administration.** There is no network administration interface. Commands go through a Unix socket in the gateway container, and changes are recorded (`./huisclos ctl audit list`). Anyone who is root or can use Docker on the server therefore controls the instance.

**What you must ensure.** Applications must not be reachable except through the gateway: their trust in the identity headers depends on it. Huisclos does not manage permissions inside an application, and the firewall does not make a vulnerable application safe.

## Limitations

- No independent security review. Few real devices have been tried, and accessibility has only been tested automatically.
- One process, one SQLite database, one server. Do not share the database between several instances.
- One domain per instance. Sessions do not carry over to another host name.
- Paths may contain only letters without accents, digits and `-`, `_`, `.`, `~`, `/`. Anything else, such as `%20`, `@`, `:`, `+` or a double slash, gets a 400 error, even for a signed-in user. Applications that put file names or such characters in their paths will not work. Query strings are not affected.
- After sign-in, the browser always goes to `/`, not to the page first requested. A link followed from another site can show the sign-in page even during a valid session.
- Session duration cannot be configured.
- HTTP/3 is disabled. The firewall inspects neither response bodies nor messages in an open WebSocket.
- The firewall refuses requests sent with `Expect: 100-continue`, which curl can add to large bodies over HTTP/1.1.
- Removing access does not undo a request already accepted.
- Huisclos can refuse a synchronised passkey but cannot delete it from the Apple or Google account that stores it.
- The webhook key cannot be rotated without recreating the GitHub webhooks.

## Troubleshooting

Start with `./huisclos status` and `./huisclos logs`. By default, logs contain neither requests nor firewall decisions.

| Symptom | Likely cause |
| --- | --- |
| Browser reports a certificate error after `init` | The certificate is not ready. `init` does not check it. Verify the DNS record and port 443, then read the logs. |
| `400 invalid request path` | Character not accepted in paths, see [Limitations](#limitations). |
| `401 authentication required` | No session, no matching route, or a route without this kind of credential. |
| `403 access denied` | The caller is known but lacks the permission. Compare `./huisclos users` with the route. |
| `403` with an empty page | Blocked by the firewall, see [Firewall rules](#firewall-rules). |
| `413` | Body larger than the `import waf` limit of the route. |
| `429` on the sign-in page | More than 60 sign-in attempts per minute from one address. |
| `502` | The gateway cannot reach the application: wrong upstream, network or port. |
| `503 access service unavailable` | The database could not be read. Read the logs. |
| Gateway does not start after a change of domain | The domain is bound to the database. Put the old one back, or create a new instance. |
| Gateway does not start after a change of image | Schema not migrated, or newer than the image, see [Update](#update). |

For anything else, open an [issue](https://github.com/iNem0o/huisclos/issues/new/choose) without secrets or raw logs. Vulnerabilities follow [SECURITY.md](../SECURITY.md).
