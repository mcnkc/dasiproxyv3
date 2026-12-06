# dasiiproxy

A self-hosted reverse proxy and traffic-protection layer for sites behind
Cloudflare. It maps domains to local ports, filters abusive traffic, explains
every block, and comes with an admin dashboard in Turkish or English. One
Node.js process, no runtime dependencies.

```
 visitors ──► Cloudflare ──► dasiiproxy :80 ──► 127.0.0.1:3000  shop.example.com
               (TLS, WAF,      │ trusted IP      127.0.0.1:3001  api.example.com
                cache)         │ bans, rate limit 127.0.0.1:3002  blog.example.com
                               │ WAF, bots, honeypots
                               │ health checks
                               └─ dashboard 127.0.0.1:8081 (SSH tunnel)
```

## Features

- **Routing.** Domain to local port, per-route timeouts, methods, body
  limits, error pages and maintenance mode. HTTP and WebSocket.
- **Trusted client IP.** `CF-Connecting-IP` is only trusted from Cloudflare
  edge addresses (ranges refreshed daily) or a local `cloudflared`; direct
  hits are refused by default.
- **Abuse protection.** Sliding-window rate limit (IPv6 per /64), escalating
  temporary bans, bans and whitelist with CIDR ranges and expiry, URL WAF
  with a monitor mode, honeypot paths, bot policy per category with
  reverse-DNS verification of search crawlers.
- **"Why was this blocked?"** Every request records the checks it passed
  through. Paste the request ID from an error page into the dashboard to see
  the trace, or test a made-up request against the current rules.
- **Health and metrics.** Upstream health checks with a circuit breaker,
  Discord alerts on down and recovery, live and historical traffic, latency
  percentiles, Prometheus `/metrics`, `/healthz`, `/readyz`, a security
  posture score.
- **Dashboard.** Turkish or English (`language` setting), responsive, dark and light, live over SSE.
  scrypt password, optional TOTP, CSRF protection, strict CSP, audit log.
- **Several users on one install (optional).** Multi-user mode, off by
  default: each person gets a workspace with its own routes, rules, bans,
  logs, secrets, tokens and Cloudflare credentials; owner, editor and
  viewer roles; every access of the machine owner to a workspace is logged
  and shown to its owner. See [docs/workspaces.md](docs/workspaces.md).
- **Operations.** Atomic state writes, hot reload, `SIGHUP` reload, daily
  access logs with retention, encrypted backups, v2 migration, Cloudflare
  DNS records for new routes.

## Install

Linux (systemd, runs as an unprivileged `dasiiproxy` user):

```sh
curl -fsSLO https://raw.githubusercontent.com/mcnkc/dasiproxyv3/main/installers/linux/install.sh
less install.sh            # read it first
sudo bash install.sh
```

Code goes to `/opt/dasiiproxy` (root-owned), state to `/var/lib/dasiiproxy`.
Re-running the script updates the install; a failed start rolls back. Pin a
release with `DASIIPROXY_REF=v3.5.0`.

Installers live per platform in `installers/`: `linux/` (script, systemd
units, update agent), `windows/` (`install.ps1`, update agent, `exe/` for
the single-file installer) and `docker/`.

**Updates from the dashboard.** Every installer except Docker sets up a
small update agent. The Güncellemeler page then lists the GitHub releases,
installs another one with one click (rollback included) and, if you turn
it on, installs new stable releases on its own. See
[docs/updates.md](docs/updates.md).

Docker (from the repository root):

```sh
docker compose up -d
docker compose run --rm dasiiproxy node bin/dasiiproxy.js set-password
```

The container listens on 8080 (mapped to 80) as a non-root user; the
dashboard is published on the host's loopback only.

Windows (PM2): run `installers\windows\install.ps1` from an elevated PowerShell. Code goes to
`C:\Program Files\dasiiproxy`, data to `C:\ProgramData\dasiiproxy`; an older
install in `C:\dasiiproxy` is migrated on the next run.

Windows (single exe, no git, npm or PM2): `dasiiproxy-setup.exe`. It holds
the project files, needs Node.js 22+ from the nodejs.org installer (.msi), puts the code in
`C:\Program Files\dasiiproxy` and the data in `C:\ProgramData\dasiiproxy`
(kept on uninstall and backed up before an update), runs the setup wizard
and registers a SYSTEM task that starts at boot. `dasiiproxy-setup.exe
/uninstall` removes code and task. CI builds the exe on every change (the
`dasiiproxy-setup` artifact); to build it yourself on Windows:
`powershell -ExecutionPolicy Bypass -File installers\windows\exe\build.ps1`
(source in `installers/windows/exe/`).

Manual: `node setup.js` (wizard), then `node server.js`. Node.js 22 or newer.

## First steps

1. Open the dashboard through a tunnel:
   `ssh -L 8081:127.0.0.1:8081 user@server`, then http://127.0.0.1:8081.
2. Add a route: Rotalar → Rota ekle, or `dasiiproxy add example.com 3000`.
3. Point the domain at the server in Cloudflare (proxied), or let dasiiproxy
   create the record (Entegrasyonlar → Cloudflare).
4. Firewall ports 80/443 to Cloudflare's ranges, or use Cloudflare Tunnel.
5. Turn on two-step verification (Ayarlar).

## CLI

```
dasiiproxy status | add <domain> <port> | remove <domain>
dasiiproxy ban <ip|cidr> [--minutes N] [--reason TEXT] | unban <ip|cidr>
dasiiproxy backup [--out FILE] [--passphrase-stdin] | restore <FILE>
dasiiproxy migrate [--from V2_DIR] [--dry-run]
dasiiproxy migrate-storage --to sqlite|json      (stop the server first)
dasiiproxy upstream add|remove|drain <domain> <host:port>
dasiiproxy attack on|off|auto|status
dasiiproxy set-password | gen-key
dasiiproxy multiuser enable|disable|status
dasiiproxy workspace create <name> | list | delete <id|slug>
dasiiproxy user create <username> [--workspace ID] [--role owner|editor|viewer]
dasiiproxy user disable|enable|reset-password <username>
(add, remove, ban, unban take --workspace <id|slug>)
```

## Documentation

- [Configuration reference](docs/configuration.md): every setting, route
  option and environment variable.
- [Security model and hardening checklist](docs/security.md)
- [Operations, monitoring and troubleshooting](docs/operations.md)
- [Admin API (OpenAPI)](docs/openapi.yaml)
- [Upgrading from 3.1 to 3.2 and from 3.0 to 3.1](docs/upgrading.md), and [from v2](docs/upgrade.md)
- 3.1 features: [Kural Motoru](docs/rules.md), [threat score](docs/scoring.md),
  [Saldırı Modu](docs/attack-mode.md), [upstreams](docs/upstreams.md),
  [microcache](docs/caching.md), [dasiiATR](docs/atr.md),
  [workers](docs/workers.md), [HTTPS and certificates](docs/https.md),
  [notifications and Cloudflare sync](docs/notifications.md),
  [API tokens, webhooks, SDK, config as code, plugins](docs/automation.md)
- [Workspaces and multi-user mode](docs/workspaces.md) (3.2, off by default)
- [Dashboard layout conventions](docs/ui-layout.md)
- [Privacy notes (KVKK/GDPR)](docs/privacy.md)
- [Benchmarks](bench/RESULTS.md) and the reports: [v3](docs/v3-report.md), [3.1](docs/v3.1-report.md), [3.2](docs/v3.2-report.md)
- [Changelog](CHANGELOG.md), [Contributing](CONTRIBUTING.md), [Security policy](SECURITY.md)

## FAQ

**Why is the dashboard only on 127.0.0.1?** It controls your traffic; an SSH
tunnel keeps it off the internet. Set `dashboardHost` only if you put it
behind your own TLS and access control.

**Can I run it without Cloudflare?** Yes: set `requireCloudflare: false`.
Client IPs then come from the socket (or `trustedProxies`).

**Do I need a database?** No. State is a few small JSON files, written
atomically; all in-memory tables are bounded.

## Development

```sh
npm test        # node:test, no dependencies
npm run lint    # syntax, DOM-sink ban, language policy
npm run bench   # local load test
npm run ui-smoke                # dashboard in a headless browser: errors, focus, layout (skips without one)
node scripts/openapi-sync.js    # after changing src/admin/routes.js
node scripts/build-error-pages.js   # after editing the error page text in that script
```

Code, comments and docs are English; everything dashboard and CLI users see
lives in `locales/tr.json` (Turkish, the reference) and `locales/en.json`
(English); the `language` setting picks one. One deliberate exception: the
error pages shown to the sites' visitors (`staticPages/*.html`) are English
and their text is hard-coded in `scripts/build-error-pages.js`.

## License

Apache-2.0
