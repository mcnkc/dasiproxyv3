# Upgrading from 3.5.0 to the next release

No file format changes.

- **WAF:** with `wafMode: block` (the default) the new SSRF, Log4Shell and
  CRLF rules block from the first request. A site that passes
  `http://127.0.0.1/...` or a cloud metadata host in a query value, or
  `${jndi:` in a header, gets 403. Run `wafMode: monitor` for a day
  first if unsure, and read the `ssrf`, `log4shell` and `crlf` rule
  names in the logs.
- **`GET /api/audit`:** the paged answer is now
  `{ items, total, page, pageSize, totalPages }` (was `limit`, `pages`),
  the same as `/api/bans` and `/api/logs`. `limit` and `q` still work
  as aliases of `pageSize` and `search`. A bad page answers
  `page.invalid`. Without paging parameters the plain array is unchanged.
- **Language:** `language` defaults to `tr`; nothing changes until it
  is set to `en` (Ayarlar, or `setup.js --language en`).
- **Catch-all DNS:** only workspace owners and platform admins create or
  remove the `*.domain` record; an editor's toggle changes the route only.

# Upgrading from 3.4.2 to 3.5.0

No file format changes. Update once more by hand; from then on the
dashboard can do it (Güncellemeler, [updates.md](updates.md)).

- **Linux:** the installer moved. Run the new one, it also sets up the
  update agent:
  `curl -fsSLO https://raw.githubusercontent.com/mcnkc/dasiproxyv3/main/installers/linux/install.sh && sudo DASIIPROXY_REF=v3.5.0 bash install.sh`.
  The systemd unit is now installed from `installers/linux/`.
- **Windows (install.ps1):** run `installers\windows\install.ps1` (new
  location) from an elevated PowerShell with `DASIIPROXY_REF=v3.5.0`. It
  registers the `dasiiproxy-update` task as your account.
- **Windows (exe):** run the 3.5.0 `dasiiproxy-setup.exe`; it registers the
  `dasiiproxy-update` task as SYSTEM.
- **Linux, old installer:** running the 3.4.x `install.sh` with
  `DASIIPROXY_REF=v3.5.0` also works (it installs `deploy/dasiiproxy.service`,
  kept for that), but sets up no update agent; run the new one once more.
- **Docker:** `docker-compose.yml` stays in the repository root, so the
  data volume keeps its name: `git pull`, then `docker compose up -d --build`
  (or `docker build -f installers/docker/Dockerfile .`). The page only
  reports new releases; the image is updated as before.
- The dashboard now asks `api.github.com` for the release list every 6
  hours. Turn it off on the Güncellemeler page if the server must not make
  that request.

# Upgrading from 3.4.1 to 3.4.2

Dashboard only; no file format or API changes. Update the code and restart.

- Multi-user mode: Üyeler and Kullanıcılar are one page (Kullanıcılar);
  bookmarks to `#/members` still open it.
- The workspace switcher moved from the bar above the page to a floating
  pill at the bottom right. Drag it where you like; a double click puts it
  back.
- Domainler shows one block per domain with its subdomains as rows.

# Upgrading from 3.4.0 to 3.4.1

No file format changes (`users.json` gains an optional `avatarUrl` per
user that 3.4.0 ignores); update the code and restart. The dashboard's CSP
now allows https images, used only for a user's own profile picture link.

# Upgrading from 3.3.0 to 3.4.0

No file format changes; update the code and restart (Linux: `install.sh`
with `DASIIPROXY_REF=v3.4.0`; Windows: `install.ps1`; Docker: rebuild).

- The dashboard is green again (the 3.2 colours); the 3.3 layout stays.
- Denetim Günlüğü is paged (5 to 50 rows per page).
- Multi-user mode: a workspace owner's export no longer contains secrets.
  To move a workspace with its Cloudflare token and notification keys,
  export it as the platform owner, or enter the secrets again after the
  import.
- If your origin is reachable from all Cloudflare ranges, read the new note
  under step 1 of [security.md](security.md): other Cloudflare accounts can
  reach it too.

# Upgrading from 3.2.2 to 3.3.0

No file format changes; update the code and restart (Linux: `install.sh`
with `DASIIPROXY_REF=v3.3.0`; Docker: rebuild).

- **Windows with `install.ps1`: run the new one.** Updating with 3.2.2's
  `install.ps1` left the files in `C:\ProgramData\dasiiproxy` with an empty
  ACL, so the service could not read its own `config.json` and
  `secrets.json` after the next restart. The 3.3.0 script resets them to
  inherit the folder's permissions. To repair by hand from an elevated
  PowerShell: `icacls "C:\ProgramData\dasiiproxy\*" /reset /T /C`.
- Upstreams no longer get client-sent `CF-Connecting-IP`,
  `True-Client-IP`, `Forwarded`, `X-Real-IP`, `X-Client-IP`,
  `X-Cluster-Client-IP` or `CF-Connecting-IPv6`; `CF-Connecting-IP` is the
  verified IP for requests through Cloudflare, `X-Forwarded-For` as before.
- API tokens need the `admin` scope to change `serverPublicIp`,
  `serverPublicIpv6`, `enableCloudflare`, `cfZoneId` and `cfZones`.
- New route option `catchAll` (off by default) and the Windows installer
  exe: see the CHANGELOG.

# Upgrading from 3.2.1 to 3.2.2

3.2.2 only changes the Windows installer (`install.ps1`); Linux, Docker
and the server code are unchanged, so those installs need no action.

On Windows, run the new `install.ps1` from an elevated PowerShell. The code
moves from `C:\dasiiproxy` to `C:\Program Files\dasiiproxy`. Data stays in
`C:\ProgramData\dasiiproxy`. State files left in `C:\dasiiproxy` move to the
data dir, the setup wizard is not run again, and the PM2 entry is replaced
so it starts the new code. State is only migrated when nobody but
administrators can write `C:\dasiiproxy` and its files (the old installer
set it up that way); otherwise the script warns and you check and copy the
files yourself. The script does not delete `C:\dasiiproxy`;
remove it yourself once the new install runs.

# Upgrading from 3.2.0 to 3.2.1

3.2.1 fixes the dashboard layout and lets the platform owner add editors
and viewers to the `default` workspace in multi-user mode
([workspaces.md](workspaces.md#the-default-workspace)). No file format
changes: the stats document gains a `default` key that 3.2.0 ignores. Update
the code (git checkout of `v3.2.1`, or `install.sh` with
`DASIIPROXY_REF=v3.2.1`) and restart.

# Upgrading from 3.1 to 3.2

3.2 adds multi-user mode (workspaces). It is **off by default** and a 3.1
installation behaves the same after the upgrade: same login, same files,
same API. See [workspaces.md](workspaces.md).

## Steps

1. Back up: `node bin/dasiiproxy.js backup --out /root/dasiiproxy-3.1.json --passphrase-stdin`.
2. Update the code (git checkout of `v3.2.1`, or `install.sh` with
   `DASIIPROXY_REF=v3.2.1`).
3. Restart: `systemctl restart dasiiproxy`.

## What changes even with the mode off

- Visitor-facing error pages are the simpler English ones (the `v3.1.0`
  tag still shipped the Turkish ones). Routes with `errorPages:
  "passthrough"` are not affected.
- `dasiiproxy backup` also contains `rules.json`.
- With `storage: "sqlite"`, the table in `dasiiproxy.db` gets a
  `workspace` column on first start. To go back to 3.1 afterwards, run
  `node bin/dasiiproxy.js migrate-storage --to json` first.
- New files appear only when you use the feature: `workspaces.json`,
  `users.json` (0600) and `workspaces/<id>/`.
- API: `POST /api/v1/routes/options`, the route option `maintenance`,
  `POST /api/v1/secrets`, `GET /api/v1/metrics/prometheus`. Nothing was
  removed or renamed.
- Dialogs in the dashboard keep keyboard focus inside them (two defects
  found in the first browser run were fixed).

## Rollback

Switch multi-user mode off if you had switched it on, install 3.1, and (if
you want the files gone) delete `workspaces.json`, `users.json` and
`workspaces/`. No 3.1 file was changed by 3.2.

# Upgrading from 3.0 to 3.1

3.1 is a drop-in upgrade. Every new feature is off (or in monitor /
dry-run mode) until you switch it on, existing files keep their format, and
no npm packages are added. For upgrades from v2 see [upgrade.md](upgrade.md).

## Steps

1. Back up: `node bin/dasiiproxy.js backup --out /root/dasiiproxy-3.0.json --passphrase-stdin`.
2. Update the code (git checkout of `v3.1.0`, or `install.sh` with
   `DASIIPROXY_REF=v3.1.0`).
3. Restart: `systemctl restart dasiiproxy`.
4. Open the dashboard. Nothing changes in behaviour until you enable
   features.

Node 22 or later is still required. `storage: "sqlite"` needs a Node
version with `node:sqlite` (22.13+ or 23.4+); otherwise JSON files are used.

## What stays the same

- `config.json`, `secrets.json`, `vhosts.json`, `blacklist.json` and
  `dpsessions.json` keep their formats; v3.0 routes (`"3000"` or
  `{ "port": 3000, ... }`) work unchanged.
- The honeypot, WAF, method, User-Agent and bot checks now run as built-in
  packs inside the rule engine with the same results (covered by an
  equivalence test against the 3.0 pipeline).
- One Discord webhook keeps working as the default notification channel.
- Single process, HTTP listener only, no status page, no plugins.

## New files you may see

| File | When |
| --- | --- |
| `rules.json`, `rules-history.json` | after the first rule change |
| `attack-state.json` | when Saldırı Modu has changed state |
| `certs/` | HTTPS certificates, origin-pull CA, ACME account key |
| `api-tokens.json` | after the first API token |
| `setup-token` | only on a fresh install without a password (first-run wizard) |
| `dasiiproxy.db` | only with `storage: "sqlite"` |
| `backups/before-apply-*` | after a config-as-code apply |
| `plugins/` | only if you add plugins |

## Features to consider, in a safe order

1. **Kural Motoru** (`docs/rules.md`): write rules in `monitor` mode, check
   the hit counters and dry-run, then switch to `enforce`.
2. **Threat score** (`docs/scoring.md`): `threatScore.enabled` with the
   default thresholds, watch scores on Oturumlar before tightening.
3. **Saldırı Modu** (`docs/attack-mode.md`): `attackMode.enabled` detects
   attacks and applies effects; Cloudflare "Under Attack" only if you allow
   it in the effects.
4. **Several upstreams per route** (`docs/upstreams.md`), **microcache**
   (`docs/caching.md`), **dasiiATR** capacity management (`docs/atr.md`).
5. **HTTPS listener** (`docs/https.md`) for Cloudflare Full (strict), then
   Authenticated Origin Pulls.
6. **Notification center and Cloudflare ban sync** (`docs/notifications.md`):
   ban sync starts in dry-run.
7. **Workers** (`docs/workers.md`): `workers: N` for more CPU; read the
   per-worker limits first.
8. **Automation** (`docs/automation.md`): API tokens, webhooks, SDK,
   config as code, plugins.
9. **Status page and storage** (`docs/operations.md`).

## Rolling back

Stop the service, check out `v3.0.0`, start it again. 3.0 ignores the new
settings keys and files. Rules written in 3.1 are not used by 3.0; bans,
routes, sessions (JSON storage) and secrets are shared. If you switched to
`storage: "sqlite"`, run `node bin/dasiiproxy.js migrate-storage --to json`
before rolling back.
