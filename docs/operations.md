# Operations

## Day to day

```sh
dasiiproxy status                       # summary, and whether the server runs
dasiiproxy add shop.example.com 3000    # new route (Cloudflare record if enabled)
dasiiproxy ban 203.0.113.0/24 --minutes 60 --reason scanner
sudo systemctl reload dasiiproxy        # re-read files (SIGHUP), no restart
journalctl -u dasiiproxy -f             # logs
```

Hot reload (`hotDomainDetect`) watches the data directory, so manual edits
of `config.json`, `vhosts.json` and `blacklist.json` apply within a second.

## Moving bans between servers

```sh
dasiiproxy bans export --format csv > bans.csv     # or --format json, --out FILE
dasiiproxy bans import bans.csv --dry-run          # counts and row errors, no change
dasiiproxy bans import bans.csv                    # merge (default)
dasiiproxy bans import bans.json --replace         # the file becomes the whole list
curl -s ... | dasiiproxy bans import -             # read the file from stdin
```

Exit codes: 0 every row used, 2 imported but some rows were invalid,
1 nothing done (bad file, refused replace).

The same is on the Yasaklar page (JSON / CSV download, import with a
preview) and in the API: `GET /api/bans/export?format=json|csv`,
`POST /api/bans/import/preview` and `POST /api/bans/import` with
`{ content, format, mode, force }` (editor role, `bans:write` token scope).

- JSON is the export document or a bare array like `blacklist.json`; CSV
  needs a header row with `target` (or `ip`) and may have `reason`,
  `source`, `created_at`, `expires_at` (ISO 8601, Unix ms or Unix seconds;
  a time without a zone is UTC; empty = permanent).
- Each row is checked: invalid IPs or ranges are reported and skipped,
  expired bans skipped, targets already banned at least as long (merge) or
  repeated in the file counted as duplicates; a longer ban in the file
  extends a live one. Ranges wider than /8 (IPv4) or /16 (IPv6), loopback
  addresses and sources other than `manual`, `rateLimit`, `honeypot`,
  `dpsession`, `score` are refused: one such row would take every site
  down or evict real automatic bans. An unclosed CSV quote rejects the
  whole file. Limits: 4 MiB and 10 000 rows per file; a JSON export holds
  one ban per line so a full export always imports again.
- Replace is refused (409 `ban.import.replaceUnsafe`; CLI exit 1) when it
  would remove bans while the file has invalid rows or adds nothing: a
  broken file must not empty the list. Send `force: true` (CLI `--force`,
  the dashboard asks for an explicit tick) when that is really meant.
- CSV cells that start with `=`, `+`, `-`, `@`, tab or CR are exported with a
  leading `'` so spreadsheets do not run them as formulas; import removes it.
- Inside a workspace, export and import cover that workspace's own bans;
  the platform's global bans are not exported or replaced.
- An import is one save of the ban file and one `ban.imported` audit entry
  (and webhook), not one `ban.created` per row. Cloudflare ban sync is not
  called; the platform's sync loop picks the new bans up on its next run
  (at most 100 changes per run, `maxRules` in total), and a workspace syncs
  from its Entegrasyonlar page as before.

## Backups

```sh
echo 'long passphrase' | dasiiproxy backup --passphrase-stdin
echo 'long passphrase' | dasiiproxy restore backups/dasiiproxy-*.json --passphrase-stdin
```

Schedule the first command with a systemd timer or cron. Restores always
back up the current state first.

## Health and monitoring

- `GET /healthz` and `GET /readyz` on the dashboard listener for probes.
- `GET /metrics` (Prometheus): requests, blocks by reason, responses by
  class, latency histogram, per-route requests, open connections,
  event-loop delay, RSS. Labels are bounded (no IPs or URLs). Scrape from
  the same machine, or create a token under Entegrasyonlar and send
  `Authorization: Bearer <token>`.
- Upstream health: every route's target is checked every 30 s (10 s while
  down). A target that is down answers 502 at once; Discord gets one alert
  when it goes down and one when it is back.

## Updating

From the dashboard: Güncellemeler (platform owner), see
[updates.md](updates.md). By hand: re-run `installers/linux/install.sh`
(optionally `DASIIPROXY_REF=<tag>`). It backs up the data directory, checks
out the release, runs `npm ci`, restarts and rolls back if the service does
not come up. The dashboard's update agent runs exactly this.

## Performance tuning

dasiiproxy runs one Node.js process. Measured on a laptop (see
`bench/RESULTS.md`) it forwards about 2 000 small requests per second per
core with keep-alive, and rejects attacks at close to the speed of the
machine. For more:

- Keep Cloudflare in front; let it absorb volumetric attacks.
- Raise open-file limits for many connections: `LimitNOFILE=65535` in the
  unit (or `ulimit -n`), and `net.core.somaxconn=4096`.
- Behind Cloudflare, keep the proxy's keep-alive timeout (75 s) above
  Cloudflare's idle timeout so the edge can reuse connections.
- `UV_THREADPOOL_SIZE=8` helps when many DNS lookups (search-bot
  verification) or file writes run at once.
- `--max-old-space-size=512` (or PM2 `max_memory_restart`) caps memory;
  all in-memory tables are bounded already.
- Run upstream applications on the same machine to keep the 127.0.0.1 hop
  short.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| Every request gets "Erişim engellendi" with 403 | Requests do not come from Cloudflare. Check `requireCloudflare`, `cloudflareTunnelProxies` (cloudflared) or `trustedProxies` (nginx). |
| Real visitors are rate limited | Shared IPs or an app making many calls. Raise `rateLimit.limit` or whitelist the range. |
| 502 for one route | Its target is down (see the route's health in the dashboard) or the port is wrong. |
| 504 on long downloads or SSE | Raise the route's `timeoutMs`. |
| Dashboard unreachable from outside | By design. Use `ssh -L 8081:127.0.0.1:8081 user@server`. |
| Locked out of the dashboard | `dasiiproxy set-password` on the server; the lock clears after 15 minutes. |
| "Why was this blocked?" | Copy the request ID from the error page into Kayıtlar → "Neden engellendi?". |

## Status page

A public page for visitors, off by default:

```json
{ "statusPage": { "enabled": true, "host": "status.example.com", "title": "Hizmet durumu", "routes": [{ "domain": "shop.example.com", "label": "Mağaza" }, "api.example.com"] } }
```

Point `status.example.com` at the server in Cloudflare (it must not be a
route). The proxy answers on that host after the usual IP, Kara Liste,
origin and Hız Sınırı checks: `/` (HTML, no scripts, strict CSP, refreshes
every 60 s) and `/status.json`. Only the listed routes appear, under their
label if one is given. Uptime for the last 24 hours and 7 days comes from a
sample per minute (kept in memory, 5-minute buckets; it starts over after a
restart). Maintenance (Bakım Modu) does not count as downtime. While Saldırı
Modu is active the page says that extra checks are on.

## First-run wizard

A fresh install has no dashboard password. At start dasiiproxy writes a
one-time code to `<data dir>/setup-token` (mode 0600; the code is never
logged) and the dashboard shows the setup wizard instead of the login:
enter the code (`sudo cat /var/lib/dasiiproxy/setup-token` with `installers/linux/install.sh`), choose the
password, optionally the time zone and the first route. The code file is
deleted afterwards and the wizard closes for good. `node bin/dasiiproxy.js
set-password` still works and also closes it. Wrong codes count towards the
login lockout.
