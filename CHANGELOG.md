# Changelog

All notable changes. Versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

## [3.6.0] - 2026-12-07

Pull requests #16 to #26, merged with review fixes. Upgrade notes:
[docs/upgrading.md](docs/upgrading.md).

### Added

- Ban import and export (#26): JSON or CSV from the Yasaklar page and
  `dasiiproxy bans export|import` (`-` reads stdin). A preview comes
  first; merge keeps the current bans, replace removes the ones not in
  the file. A replace that would delete bans while the file has invalid
  rows or nothing to add stops (409 `ban.import.replaceUnsafe`) until it
  is confirmed (`--force`). Ranges wider than /8 (IPv4) or /16 (IPv6)
  and loopback are refused; CSV cells are guarded against formulas.
- Certificate expiry notifications (#17): `certs_expiring` and
  `certs_expired`, to the workspace whose domains the certificate covers;
  warnings wait for the end of quiet hours.
- Wildcard DNS for catch-all domains (#18): with Cloudflare on, turning
  catch-all on adds `*.domain` and turning it off removes only the record
  dasiiproxy added. Owner role only; a hand-made record is never touched.
- WAF rules (#23): SSRF (cloud metadata hosts, loopback as a whole query
  value), Log4Shell (also in header values) and CRLF injection.
- Webhook retries (#22): only transient failures, Retry-After honoured
  (it can only lengthen the wait), jitter, no retry for certificate
  errors or a hook removed meanwhile.
- English dashboard (#24): `language` setting (`tr`, `en`) for the
  dashboard, CLI, setup, notifications, API errors and the status page;
  `setup.js --language`.
- Traffic by country (#25) on the overview, from `CF-IPCountry`.
- Audit log filters (#20): text, event, IP, user and date range.

### Changed

- Bans, logs and the audit log are paged on the server (#19, #20) with
  one contract: `?page=&pageSize=&search=` answering
  `{ items, total, page, pageSize, totalPages }`; a page past the end
  answers the last page. Search folds the Turkish dotted and dotless i.
- Windows update agent (#16): an admin-only lock file instead of a
  global mutex; directories are checked before the lock.
- Form rows (#21): buttons line up with fields in Firefox.

## [3.5.0] - 2026-11-30

Upgrade notes: [docs/upgrading.md](docs/upgrading.md).

### Added

- Güncellemeler page (platform owner): the GitHub releases of the project
  with their notes, the running version and install kind, one-click
  install of another release (upgrade, or downgrade to v3.5.0 or newer)
  with progress, the agent's log and a cancel for a queued request. A dot
  on the menu item when a newer release exists. Switches: check for
  releases every 6 hours (on by default), install new stable releases on
  their own (off by default; a release whose run failed is not retried on
  its own). API: `GET /api/v1/updates`, `POST /api/v1/updates/check`,
  `/install`, `/cancel`, `/settings`; audit events `update.requested`,
  `update.cancelled`, `update.settings`. See [docs/updates.md](docs/updates.md).
- Update agents, set up by the installers, that do the install with the
  rights the service does not have: on Linux a root systemd path unit
  (`dasiiproxy-update.path` / `.service`) that runs `install.sh` with the
  requested tag; on Windows a scheduled task (`dasiiproxy-update`) that runs
  `install.ps1` with the tag, or for the exe install downloads the tag's
  source, builds its installer and runs it, restoring the old code if the
  new version does not start. The service and the agent only share files
  in `<data>/update/`; the tag is checked against the same strict pattern
  on both sides.

### Changed

- Installers are grouped per platform under `installers/`: `linux/`
  (`install.sh`, systemd units, update agent), `windows/` (`install.ps1`,
  update agent, `exe/` with the single-file installer) and `docker/`
  (`Dockerfile`; build from the repository root with
  `-f installers/docker/Dockerfile`). `install.sh` and `install.ps1` stay in
  the root as stubs that run the new ones (or print their new URL).
  `docker-compose.yml` stays in the root (Compose names the data volume
  after its folder) and `deploy/dasiiproxy.service` is kept for 3.4.x
  installers, which install it after checking out the new tag.
- The exe installer no longer opens a browser when run with `/yes`.

### Security and fixes (review of the update feature)

- The Windows agent builds and runs the setup exe only in an admin-only
  work dir: `C:ProgramDatadasiiproxy-backups` must be admin-only (it is
  created so when missing), each run gets its own protected folder.
  Before, a local user could pre-create the folder and swap the exe the
  SYSTEM task runs.
- Both agents enforce the v3.5.0 floor themselves (the request file is
  written by the unprivileged service), write `running` before removing
  the request (the page no longer loses a starting run, and a second
  request cannot slip in), and the Linux agent reports a run stopped by
  its systemd timeout as failed.
- Linux agent: the lock is not inherited by the restarted service, which
  made every later agent run exit at once outside systemd.
- Windows: `install.ps1` exits 3 after a rollback and the agent reports it
  as rolled back.
- Automatic updates do not queue the same release again after a run that
  finished without changing the version.
- The release cache with long notes is read back after a restart; the
  update files are read through one descriptor (no symlink or FIFO swap).
- Dashboard: polling stops on an expired session (the login form was reset
  every 3 s), the menu dot survives a workspace switch, the Ayarlar link
  only shows where the page exists.
- The exe build no longer packs its own output dir.
- CodeQL gate: pull requests are analysed diff-informed, so accepted
  entries that match nothing there are only noted (pushes still fail).

## [3.4.2] - 2026-11-29

Upgrade notes: [docs/upgrading.md](docs/upgrading.md).

### Changed

- Multi-user mode: Üyeler and Kullanıcılar are one page, Kullanıcılar. It
  shows the open workspace's members (add, role, remove; account controls
  for the platform owner) and, for the platform owner, every account below
  them ("Tüm Kullanıcılar"). A workspace owner sees the members part only.
  The old `#/members` address opens the page.
- Domainler page: one block per domain whose head row is the base route
  (name, health, target, requests, catch-all, actions), with the subdomains
  as flat rows on a tree line below it. No more cards in cards, no repeated
  domain name, no big icon tiles; the "Domainler" heading under the page
  title is gone (the counts stay as a small line). On phones the actions go
  under the name and "Subdomain ekle" is an icon.
- Multi-user mode: the workspace bar above every page is now a floating
  pill at the bottom right (above the phone bottom bar), like a chat
  launcher. It shows the workspace and the role and opens a small panel to
  switch; it can be dragged anywhere (the place is kept in the browser, a
  double click puts it back). While the platform owner is in somebody
  else's workspace the pill itself is the warning ("Yönetici modu", warning
  colour); the full notice is in its panel.

## [3.4.1] - 2026-11-29

### Added

- Multi-user mode: a profile picture per user, set from the profile menu
  ("Profil fotoğrafı") or `POST /api/v1/me/avatar` `{ url }`. Only an
  `https://` link is kept (nothing is uploaded or stored); it shows in the
  profile button, to its owner only, loaded without a referrer, and falls
  back to the initials when it does not load. Changes are audited
  (`user.avatarChanged`, without the link).

### Changed

- Dashboard CSP: `img-src 'self' https:` (for those links); scripts,
  styles and connections stay same-origin.
- The profile button shows the user's initials instead of a fixed "DP".

## [3.4.0] - 2026-11-29

Upgrade notes: [docs/upgrading.md](docs/upgrading.md).

### Added

- Denetim Günlüğü is paged: Önceki / Sonraki, the page and entry count, and
  5, 10, 15, 25 or 50 rows per page (default 10, remembered in the
  browser). The page holds the latest 500 entries the server keeps; IPs stay
  on one line.

### Changed

- Dashboard colours are back to the green 3.2 palette (near-black grounds,
  white primary buttons, green brand mark, active state and "ok"); 3.3.0's
  blue "Ice Terminal" palette is gone. Layout, pages and the Domainler page
  are unchanged.
- Workspace exports: secrets (Cloudflare token, notification keys) are only
  included in the platform owner's export; a workspace owner's export leaves
  them out, so they are entered again after an import.
- `.github/CODEOWNERS` covers the workflows and the CodeQL gate.

### Security

- A workspace owner's export carried the Cloudflare token in plain text
  inside the sealed document, so a co-owner could read a token the
  dashboard only shows as last4 (see Changed).
- `GET /api/v1/cloudflare/dns` (open to viewers) made up to 200 Cloudflare
  calls per request; the answer is now shared for 30 seconds and concurrent
  requests wait for one lookup, so refreshing cannot use up the account's
  API rate limit.
- Removing a route cleaned the Cloudflare DNS record of the raw input
  (`B.TEST.` missed `b.test`); it now uses the stored host.
- docs/security.md and docs/https.md: Cloudflare's ranges and its shared
  origin-pull certificate are the same for every account, so another
  account can reach the origin through the edge and skip your zone's
  Cloudflare rules. Use Cloudflare Tunnel, or Authenticated Origin Pulls
  with your own zone-level certificate and port 80 closed.

## [3.3.0] - 2026-11-29

Report: [docs/v3.3-report.md](docs/v3.3-report.md).

### Added

- Domains and subdomains: the Rotalar page is now Domainler. Each domain is
  one block with its base route and its subdomains; "Subdomain ekle" asks
  only for the prefix. A route can catch every subdomain without a route of
  its own (`catchAll`, off by default; then such a subdomain gets the
  built-in 404 page as before). Exact routes always win, like a DNS
  wildcard a closer route stops the search, status page hosts are never
  taken. Set through `POST /api/v1/routes/upstreams` (platform owner).
- `?scope=workspace` on `GET /api/metrics`, `/api/metrics/history`,
  `/api/summary` and `/api/events`: the platform owner sees the default
  workspace's own numbers, without blocked IPs of other workspaces.
- Windows installer exe (`installer/windows`): one file that installs or
  updates without git, npm or PM2; built and unpacked by CI on every change
  (artifact `dasiiproxy-setup`).
- ui-smoke runs in Firefox too (WebDriver BiDi) and has a `--volume` mode
  (160 routes, 120 rules).

### Changed

- Dashboard design language "Ice Terminal" from the brand palette (Void
  Black, Surface Dark, the Neon Ice Blue to Deep Steel Blue gradient,
  terminal status colours); dark and light themes from the same tokens.
- Setup wizard: own header, two-step stepper, even field spacing.
- Phones: the bottom bar shows four pages and "Daha fazla" (every page in a
  sheet) instead of scrolling sideways; two stat cards per row.
- CI: actions/checkout, setup-node and upload-artifact v7, codeql-action v4.
  The CodeQL gate accepts reviewed findings listed in
  `.github/codeql/accepted.json` (rule, file, count, reason).

### Fixed

- The main panel moved sideways between short and long pages (scrollbar);
  the scrollbar's space is now always kept.
- Windows `install.ps1` (3.2.2): an update left every existing file in
  `C:\ProgramData\dasiiproxy` (`secrets.json`, `config.json`, ...) with an
  empty ACL (`icacls /inheritance:r ... /T`), so the service could not read
  them after a restart. The grant is now set on the folder and everything
  inside inherits it; running the new `install.ps1` repairs such files.
- Catch-all routes and the microcache: one subdomain could get another's
  cached page (the key was the route's host). Pages are keyed by the
  visitor's host, and purging a domain clears its subdomains too.

### Security

- Upstreams no longer receive client-sent client IP headers. `X-Real-IP`
  was dropped before, but `CF-Connecting-IP`, `True-Client-IP` and
  `Forwarded` from the client passed through; with `requireCloudflare: false`
  a direct client could hand an app that trusts `CF-Connecting-IP` any
  address. They are now dropped (with `CF-Connecting-IPv6`, `X-Client-IP`,
  `X-Cluster-Client-IP`), and `CF-Connecting-IP` is set to the verified IP
  for requests that came through Cloudflare.
- API tokens: `serverPublicIp`, `serverPublicIpv6`, `enableCloudflare`,
  `cfZoneId` and `cfZones` now need the `admin` scope. A `config:write`
  token could set the server IP, and the next DNS sync pointed every
  route's Cloudflare records at it, in the workspaces too.
- Windows data and backup folders: any user may create them in ProgramData
  first and fill them (`plugins/`, `config.json`). An existing folder is
  now used only when it is already admin-only with no junction or symlink
  inside, otherwise the installer stops before touching anything; a new one
  must be the installer's own and empty. Then owner Administrators,
  explicit entries reset, the grants, checked. The backups (with
  `secrets.json`) were readable by every local user.
- Windows installer exe (runs elevated, service as SYSTEM): system tools by
  full path from System32 (a `powershell.exe` next to the downloaded exe
  would have run as admin); `node.exe` only from an admin-only Program Files
  folder, and no winget (it lives in the user's profile), so Node.js comes
  from the nodejs.org installer; data dir for Administrators and SYSTEM only; `C:\dasiiproxy`
  state migrated only when admin-only, and copied; it refuses to unpack
  over an `install.ps1` checkout; only git-tracked files are packed. CI
  publishes the exe (with its SHA256) only from `main`, never from a pull
  request.
- CodeQL gate fails closed (no SARIF file or no runs) and matches the
  reviewed `forward.js` flow by its message; an entry that matches nothing
  fails the job so it is pruned.

## [3.2.2] - 2026-11-29

Upgrade notes: [docs/upgrading.md](docs/upgrading.md). Windows installer
fixes contributed by [@efecrtgl](https://github.com/efecrtgl) (#13).

### Fixed

- Windows installer (`install.ps1`) on Windows Server: the code now lives in
  `C:\Program Files\dasiiproxy` and keeps the inherited Program Files ACLs
  (rewriting ACLs on a new `C:\dasiiproxy` failed with "Access is denied" on
  hardened servers); the data dir ACL grants the installing user by SID
  instead of `%USERNAME%`, which failed for domain accounts and localized
  Windows; git runs with `safe.directory` so updates no longer stop with
  "detected dubious ownership"; a non-elevated run stops with a clear
  message. An existing `C:\dasiiproxy` install is migrated (state moved to
  the data dir, PM2 entry replaced).
- Windows installer on a fresh install: the first `pm2 jlist` printed the
  PM2 daemon banner before the JSON, and Windows PowerShell 5.1 parsed an
  empty PM2 list into a value that failed under StrictMode; both stopped
  the install. With other PM2 apps present, the dasiiproxy entry was also
  misread. The script now starts the daemon first and reads the list
  entry by entry.
- Windows installer started with `powershell.exe` from PowerShell 7: the
  inherited PS 7 module path made `Get-Acl` and `Compress-Archive` fail to
  load. The script rebuilds Windows PowerShell's own module path.

### Security

- Windows installer migration: any local user can create `C:\dasiiproxy`,
  and a folder made there inherits Modify for Authenticated Users, so a
  planted `config.json` could have become the service's state. State
  files are now only taken from `C:\dasiiproxy` when the folder and each
  file are owned by Administrators, SYSTEM or the installing user, are not
  junctions or symlinks, and no one else can write, delete or re-permission
  them (as the old installer left them). They are copied, not moved, so
  they get the data dir's owner and ACL. Anything else is skipped with a
  warning.

## [3.2.1] - 2026-11-29

Upgrade notes: [docs/upgrading.md](docs/upgrading.md). Report: [docs/v3.2.1-report.md](docs/v3.2.1-report.md).

### Fixed

- Dashboard layout: the content area stopped at 1320px and left a dead
  strip on wide screens; it now fills the main panel (one `clamp()` gutter,
  16 to 32px) and only stops growing above 2560px. Page header actions
  (search and buttons) sit in one row; card grids are one grid with equal
  card heights and no lone half-width card; stat cards fill their row;
  form fields line up (Hız Sınırı in one row, Bot politikası as 2 x 2).
  Shared primitives and rules: [docs/ui-layout.md](docs/ui-layout.md).
  No change to colors, fonts, icons or wording.
- Live updates (SSE) of a member of the default workspace ended at once:
  the stream's session recheck needed a workspace runtime, which the
  default workspace does not have.

### Added

- Multi-user mode: the platform owner can add editors and viewers to the
  `default` workspace ("Kullanıcı Ekle", the default workspace's Üyeler
  page, or `dasiiproxy user create <name> --workspace default --role
  editor|viewer`). The platform owner stays its only owner (`Sahip` is
  refused with `workspace.default.role`). These users see the default
  workspace's own data only: no platform settings, channels, certificates,
  machine facts, posture checks, other workspaces or platform pages; their
  statistics count requests to default's routes, not the platform totals.
  The global whitelist, bans, rules and settings stay read-only for them
  (they act on every workspace); an editor changes route options and the
  cache of default's routes. See
  [docs/workspaces.md](docs/workspaces.md#the-default-workspace).
- `npm run ui-smoke` checks the layout of every dashboard page at 360,
  768, 1280, 1440, 1920 and 2560px (dead strip, header row, card grid rows,
  spacing scale, form alignment) and prints a table per page and width.

## [3.2.0] - 2026-11-29

Upgrade notes: [docs/upgrading.md](docs/upgrading.md). Multi-user mode is
off by default; with it off the installation behaves like 3.1.

### Added

- Multi-user mode ("Çoklu Kullanıcı Modu"), off by default
  (`multiUser.enabled`): workspaces, user accounts with roles, and the
  platform owner. See [docs/workspaces.md](docs/workspaces.md). With the
  mode off nothing changes. `dasiiproxy multiuser enable|disable|status`;
  `dasiiproxy migrate` now also writes the workspace model
  (`workspaces.json`, `users.json`) without touching existing files.
- Workspace API under `/api/v1/workspaces/{id}/...` with roles (owner,
  editor, viewer), workspace- and role-scoped API tokens, management API
  for workspaces, members and users, and the admin access trail. CLI:
  `dasiiproxy workspace create|list|delete`, `dasiiproxy user
  create|disable|enable|reset-password`, `--workspace` on `add`, `remove`,
  `ban`, `unban`. `docs/openapi.yaml` is now checked against the route table
  (`node scripts/openapi-sync.js`).
- Per workspace: sealed secrets (`POST .../secrets`), Cloudflare token and
  zone(s), notification channels, outbound webhooks, custom error pages
  (`.../error-pages`), a status page, encrypted export and import.
  `dasiiproxy backup` and `restore` now include `rules.json`, the workspace
  model and every workspace.
- Dashboard: "Çoklu Kullanıcı Modu" card in Ayarlar, login with Kullanıcı
  Adı, forced "Şifreni Değiştir" step, workspace switcher, pages Üyeler,
  Yönetici Erişimleri, Çalışma Alanları, Kullanıcılar and Platform
  Denetimi, "Kullanıcı Ekle" with a one-time generated password.
- Route option `maintenance` (maintenance page while the route keeps its
  target) and `POST /api/v1/routes/options`.
- `scripts/ui-smoke.mjs`: dashboard smoke test in a headless browser (no
  dependencies).
- Benchmark scenario `g` (dashboard polling) and `BENCH_WORKERS`.

### Fixed

- Dashboard dialogs: Tab could leave a dialog whose last control is an icon
  button; editing a route left focus behind the dialog.
- Status page: a long title without spaces no longer widens the page on
  small screens.

### Changed

- Error pages (`staticPages/*.html`) are simpler (plain numeral instead of
  the halftone SVG, no radar rings; about 3.6 KB each instead of 40 KB) with
  the same look, and English by default. Their text lives in
  `scripts/build-error-pages.js`, no longer in `locales/tr.json`.
  Note: the `v3.1.0` tag still ships the old Turkish pages; the English ones
  arrive with this release.

## [3.1.0] - 2026-11-28

Upgrade notes: [docs/upgrading.md](docs/upgrading.md). Every new feature is
off or in monitor/dry-run mode by default.

### Fixed

- Upstream or client headers named `__proto__`, `constructor` or `prototype`
  are never forwarded.
- `install.sh` no longer aborts without a terminal (Docker, CI, cron): the
  terminal check now opens `/dev/tty` instead of testing its permissions.

### Changed

- Cloudflare DNS code moved to `src/integrations/cloudflare.js`. Records
  dasiiproxy created are now updated in place when the server IP changes;
  records made by hand (or CNAMEs) are reported as foreign and left alone.

### Added

- Rule engine ("Kural Motoru"): data-driven rules with conditions on host,
  path, method, query, headers, IP/CIDR, country, bot class, request rate
  and session age; actions allow, block, drop, rate_limit, tag, redirect,
  set_header, route and log; monitor mode; versions with rollback; test and
  dry-run endpoints under `/api/v1/rules`. No user regular expressions.
  The honeypot, WAF, method, User-Agent and bot checks are built-in packs in
  the same ordered list with unchanged behaviour. See `docs/rules.md`.
- Dashboard page Kural Motoru: ordered rule list (drag or arrow buttons),
  mode and on/off switches, hit counters, editor with guided form and JSON
  view, test and dry run before saving, version history with diff and
  rollback; the "Neden engellendi?" drawer links to the deciding rule.
- Adaptive threat scoring ("dasiiShield", off by default): per-client
  (IPv6 per /64) and per-session scores from weighted signals (honeypot,
  WAF, fake crawlers, rule blocks, rate limits, request spikes, header
  anomalies, ban matches, error responses) with exponential decay, bounded
  memory and explanations; the `score` rule field; an optional policy
  (warn, stricter rate limit, escalating temporary bans); score drawer on
  Oturumlar and Yasaklar; `dasii_threat_score_*` metrics. See
  `docs/scoring.md`.
- Automatic attack mode ("Saldırı Modu", detection off by default): state
  machine normal, elevated, attack, recovering with EWMA baselines,
  hysteresis and minimum durations; while active: stricter per-client
  limit, strict bot policy, lower score thresholds, no keep-alive for
  direct clients, banned clients dropped, optional Cloudflare "Under
  Attack" level that is always restored afterwards (retried until it
  works); manual control in the dashboard, API and `dasiiproxy attack
  on|off|auto|status`; Discord alerts with peak stats; banner and timeline
  in the dashboard. See `docs/attack-mode.md`.
- Several upstreams per route (TCP, Unix sockets, HTTPS with certificate
  checks), load balancing (round-robin, weighted, least-conn, ip-hash),
  per-upstream health with backups, one retry of idempotent requests on
  another upstream, canary with promote/abort, drain; upstream editor on
  the Rotalar page; `dasiiproxy upstream add|remove|drain`. See
  `docs/upstreams.md`.
- Storage adapter for sessions and statistics: JSON (default) or
  `node:sqlite`; `dasiiproxy migrate-storage --to sqlite|json`.
- Public status page (off by default) with uptime and labels; first-run
  web wizard with a one-time setup code.
- Scoped API tokens (hashed at rest, expiry, revoke, audit), outbound
  webhooks (signed, retried), `sdk/` client, config as code (`dasiiproxy
  config export|validate|diff|apply` and `/api/v1/config/*`), trusted plugin
  system (`plugins`, off by default).
- Notification center: Discord, Telegram and HMAC-signed webhooks, routing
  by event and severity, dedup, quiet hours with digest, test button;
  certificate expiry alerts.
- Cloudflare ban sync (off, dry-run by default) into IP Access Rules with
  drift detection and alerts; read-only DNS status per route with a fix
  action.
- HTTPS listener (off by default): SNI certificate store with live reload,
  self-signed fallback, Cloudflare Origin Certificate import, Authenticated
  Origin Pulls (mTLS, fail closed without a CA), ACME HTTP-01 issuance and
  renewal (tested against a mock CA), Sertifikalar page, `/api/v1/certs*`.
- Worker processes (`workers`, `DASIIPROXY_WORKERS`; default 1 keeps the
  single process): node:cluster supervisor, leader owns files and the
  dashboard, followers send bans and attack samples over IPC, attack state
  mirrored, rolling restart (dashboard, API, SIGUSR2), crash respawn with
  backoff.
- dasiiATR 2 capacity management (off by default): priority classes per
  route (`critical`, `normal`, `low`), reserved capacity for critical,
  per-route `maxConcurrent`, bounded FIFO queues, shedding low then normal,
  503 with `Retry-After`; `/api/v1/atr`, metrics, dashboard controls;
  `migrate` converts v2 `priority_sites.json`.
- Microcache per route (off by default): 1-10 s for anonymous GET/HEAD,
  request coalescing, conservative stale-while-revalidate, Vary-aware keys,
  purge (dashboard, API), `X-Dasii-Cache` header, metrics.
- Compression (off by default) with gzip/brotli for clients that did not
  come through Cloudflare; paused under attack mode or a busy event loop.
- Settings `blockedCountries` (country pack, off by default) and
  `botRulesEnabled`.
- `scripts/test-install.sh`: installs and updates in a clean `ubuntu:24.04`
  container and checks owners, modes, the unit file and the running
  service; runs in CI.

## 3.0.0 - 2026-11-28

A rewrite-level release: from "a proxy with filters" to a self-hosted
traffic-protection and routing platform. See [docs/upgrade.md](docs/upgrade.md).

### Security

- Client IP is trusted from Cloudflare edge ranges (bundled, refreshed
  daily, overridable) or a configured `cloudflared` only; spoofed
  `CF-Connecting-IP`/`cf-ray` from other peers is ignored. `requireCloudflare`
  (default on), `trustedProxies` for nginx/LB setups.
- Dashboard: scrypt password hash, session cookies (HttpOnly, SameSite=Strict,
  Secure on HTTPS), CSRF tokens, login throttling per IP (/64) and account,
  optional TOTP with replay protection, bound to 127.0.0.1, no CORS, strict
  CSP without inline script or style, no third-party requests.
- Secrets moved to `secrets.json` (0600) or environment variables; the API
  only reports whether they are set. Settings writes are allow-listed and
  validated.
- dpsession API: Bearer key of at least 32 random bytes, constant-time
  comparison, rate limited, runs after the security checks.
- Route validation (port 1-65535 or `maintenance`, host names), `Map`
  storage, WebSocket upgrades go through the same checks as HTTP.
- Installer runs the service as an unprivileged user with
  `CAP_NET_BIND_SERVICE`; code directory root-owned; Docker image non-root.
- Audit log of every admin action, with secret redaction in all logs.

### Added

- Explainable decisions: every request has a trace; look it up by the
  request ID printed on error pages, and test made-up requests (what-if).
- Bans with reason, source and expiry, CIDR ranges, CIDR whitelist,
  escalating temporary auto-bans (10 min, 1 h, 24 h).
- Honeypot paths with temporary bans (browser requests never banned).
- Bot policy per category (AI training, AI search, SEO tools, search
  engines) with reverse-DNS verification of search crawlers.
- WAF rewrite: named rules, double decoding, normalisation, linear-time
  patterns, monitor mode.
- Upstream health checks with a circuit breaker; Discord alerts when a
  target goes down and when it is back.
- Metrics: live connections, rolling p50/p95/p99, 1 h to 30 d history,
  Prometheus `/metrics`, `/healthz`, `/readyz`, security posture score.
- New Turkish dashboard on the Nightgauge design: overview with live data
  over SSE, routes, security, sessions, bans, logs, integrations, settings,
  audit log, command palette, dark and light themes, responsive.
- New error pages (halftone numeral, request ID), generated from `tr.json`.
- CLI: `status`, `add`, `remove`, `ban`, `unban`, `backup`/`restore`
  (optionally AES-256-GCM encrypted), `migrate` (v2 to v3, with dry run
  and report), `set-password`, `gen-key`.
- systemd unit, PM2 file, Dockerfile and compose file, `SIGHUP` reload.
- Cloudflare: no duplicate records, AAAA support, cleanup on route removal.
- Zero-dependency lint enforcing the language policy and the DOM-sink ban;
  GitHub Actions (lint, test, audit, Docker, shellcheck), CodeQL, Dependabot.

### Changed

- `http-proxy` replaced by a `node:http` forwarder with keep-alive agents:
  Host preserved, `X-Forwarded-For` set to the verified IP, 502/504 mapping,
  per-route timeouts, body limits enforced while streaming.
- Upstream JSON errors pass through; HTML and text error bodies are replaced.
- Rate limit reads `rateLimit` from the config; IPv6 counted per /64.
- `blockAIBots` no longer blocks Googlebot, Bingbot or Applebot.
- PUT, PATCH and DELETE allowed by default; methods and minimum User-Agent
  length configurable per route.
- Atomic, debounced writes for all state; access log as one stream per day
  with retention; hot reload watches the directory.
- English README and documentation; all user-facing text in `locales/tr.json`.

### Removed

- The unfinished priority router (ATR) and its settings.
- `/classic` dashboard, `?auth=` login, plaintext passwords.
