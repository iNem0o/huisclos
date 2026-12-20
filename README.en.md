<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/huisclos-horizontal-light.svg">
  <img src="docs/brand/huisclos-horizontal-dark.svg" alt="Huisclos" width="300">
</picture>

# One way in to your web applications

[Version française](README.md) · [Guide](docs/guide.en.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

Huisclos is an open-source gateway you host on your own server. It decides who can reach each of your applications, person or machine.

It is a [Caddy](https://caddyserver.com) build with access control included. Huisclos sits in front of private web applications and lets a request through only if the caller is known and has the right for that route. People sign in with passkeys. Scripts and services use tokens, client certificates or signed webhooks. State is kept in SQLite, and the [Coraza](https://coraza.io) web application firewall inspects requests with the OWASP Core Rule Set.

It is meant for someone who hosts a few applications on one Linux server and wants a single sign-in in front of them without running a separate identity provider. It is not an SSO or OIDC server.

## Status

This is a young personal project, before its first release.

- No signed release or public image exists yet. Installing means building the image from source.
- No independent security review has been done. Use it for trials, not as the only protection of sensitive data.
- It runs as a single instance on linux/amd64, without high availability.
- The sign-in pages and the `huisclos` command are in French only.

Read the [limitations](docs/guide.en.md#limitations) before you expose anything.

## How it works

```text
   browser · script · webhook sender
                │ HTTPS
                ▼
┌─ Huisclos, one Caddy process ───────────────────────────┐
│ 1. TLS           certificate obtained through ACME      │
│ 2. Coraza        filters known attacks, limits bodies   │
│ 3. access_guard  who is calling? is the right granted?  │◄──► SQLite
│ 4. reverse_proxy adds the X-Huisclos-* identity headers │
└───────────────┬─────────────────────────────────────────┘
                │ private network
                ▼
         your application
```

Each route in the Caddyfile names one permission, such as `wiki access /`. `access_guard` identifies the caller, then checks that permission in SQLite on every request. Anything without a matching route or a valid identity is refused. The application can read the user name from the headers, or keep its own login.

## Features

- Passkey sign-in with user verification, no passwords. Single-use invitation links, valid for 24 hours.
- One permission per application, granted or withdrawn from the command line.
- Tokens, client certificates (mTLS) and GitLab or GitHub webhooks, limited to the rights of their owner.
- An account page where each person manages passkeys, sessions and machine credentials.
- Open WebSocket and streaming connections closed shortly after access is withdrawn.
- One command to install, invite, back up and restore.

## Quick start

You need a linux/amd64 server with Docker, Compose v2, Python 3.9 or later, Git and Make, and a domain name pointing to it with ports 80 and 443 open.

```sh
git clone https://github.com/iNem0o/huisclos.git
cd huisclos
make image                          # builds huisclos:local
cp -r deploy ../huisclos-instance
cd ../huisclos-instance
cp huisclos.env.example huisclos.env
cp compose.override.example.yaml compose.override.yaml   # small test application
```

In `huisclos.env`, set these values (the second line has to be added):

```sh
HUISCLOS_IMAGE=huisclos:local
HUISCLOS_ALLOW_UNPINNED_IMAGE=1
HUISCLOS_DOMAIN=auth.example.net
HUISCLOS_ACME_EMAIL=you@example.net
```

Then start the gateway, open the printed link on the device that will hold your passkey, and activate the account:

```sh
./huisclos init --no-pull
./huisclos activate admin
```

Your domain now asks for the passkey before showing the test application. The [guide](docs/guide.en.md) covers your own applications, other people, machine credentials, backups and updates.

## Building and testing

The exact Go version is in `go.mod`. Versions of Caddy, Coraza, the rule set and the build images are in `versions.json`.

```sh
make verify     # go mod verify, go vet, go test
make build      # dist/caddy and dist/accessctl
```

## Licence

[Apache-2.0](LICENSE). See also [NOTICE](NOTICE) and the [licences of the Go dependencies](third-party/index.json).
