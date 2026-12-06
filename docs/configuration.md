# Configuration reference

All state lives in the data directory: `DASIIPROXY_DATA_DIR`, by default the
code directory (`/var/lib/dasiiproxy` for systemd installs, `/data` in
Docker). Settings can be changed in the dashboard, with the CLI, or by
editing the files; with `hotDomainDetect` on, file edits apply within a
second, otherwise run `systemctl reload dasiiproxy` (SIGHUP).

Every write through the dashboard API is validated against an allow-list
with types and ranges. Unknown keys are rejected.

## Files

| File | Mode | Content |
| --- | --- | --- |
| `config.json` | 0600 | Settings below (no secrets). Start from `config.example.json`. |
| `secrets.json` | 0600 | `dashboardPasswordHash` (scrypt), `totpSecret`, `dpSessionApiKey`, `cfApiToken`, `discordWebhook`, `metricsToken`, `telegramBotToken`, `notifyWebhookSecret`. |
| `vhosts.json` | 0600 | Routes, see below. |
| `rules.json` | 0600 | User rules of the rule engine and the order of the built-in packs. See [rules.md](rules.md). |
| `rules-history.json` | 0600 | Last 50 versions of the rule set, for rollback. |
| `blacklist.json` | 0600 | Bans: `[{ "target", "reason", "source", "createdAt", "expiresAt" }]`. A plain v2 list of IPs also loads. |
| `dpsessions.json` | 0600 | Fingerprint to session ID map. |
| `stats.json` | 0600 | Hourly traffic history (30 days). |
| `audit.log` | 0600 | Admin actions, JSON lines; rotates to `audit.log.1` at 10 MB. |
| `cloudflare-ips.json` | | Last fetched Cloudflare ranges (refreshed daily). |
| `cert-alerts.json` | 0600 | Certificate expiry alerts already sent: `{ "<cert name>": { "fp", "level" } }`. Safe to delete (alerts for the current level are sent again). See [https.md](https.md). |
| `logs/access-YYYY-MM-DD.log` | 0640 | Access log of allowed requests. |
| `backups/` | 0600 | `dasiiproxy backup`, and automatic copies before restore and migrate. |

## Settings (`config.json`)

### Trust and network

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `requireCloudflare` | bool | `true` | Refuse requests that did not come through Cloudflare (403). |
| `cloudflareTunnelProxies` | CIDR[] | `[]` | Addresses of a local `cloudflared`; `CF-Connecting-IP` is trusted from them. |
| `trustedProxies` | CIDR[] | `[]` | Other proxies in front (nginx, LB). Only the last `X-Forwarded-For` hop is trusted. |
| `cloudflareRanges` | CIDR[] | bundled | Override the Cloudflare range list. |
| `cloudflareIpRefresh` | bool | `true` | Fetch the Cloudflare ranges daily. |
| `dashboardHost` | string | `127.0.0.1` | Dashboard bind address. Keep it on loopback and use an SSH tunnel. |
| `dashboardPort` | int | `8081` | Dashboard port. |
| `dashboardCookieSecure` | `auto`/bool | `auto` | `Secure` cookie flag; `auto` sets it for HTTPS requests. |
| `metricsAllowLoopback` | bool | `true` | `/metrics` without a token for direct local scrapers. |
| `timezone` | IANA zone | `Europe/Istanbul` | Time zone for dates in the dashboard and alerts. |
| `language` | `tr`/`en` | `tr` | Language of the dashboard, CLI output, notifications, API error messages, the status page and the short rule block messages (`locales/<language>.json`; a string missing in English falls back to Turkish). Set in Ayarlar / Settings, Appearance; platform-wide, not per user. |

### Abuse protection

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `rateLimit` | `{limit, window}` | `{120, 60000}` | Requests per window (ms) per client (IPv4 address or IPv6 /64). Over the limit: 429. |
| `rateLimitBanMultiplier` | int 0-1000 | `5` | Above `limit x multiplier` the client is banned for 10 min, then 1 h, then 24 h (strikes remembered for 24 h). `0` disables auto-bans. |
| `ipWhitelist` | IP/CIDR[] | `[]` | Skips blacklist, rate limit, honeypots and global maintenance. |
| `wafMode` | `block`/`monitor`/`off` | `block` | WAF on the URL (and header values for Log4Shell): traversal, dotfiles, system files, SQLi, XSS, PHP injection, null bytes, Log4Shell, SSRF (cloud metadata hosts anywhere in the URL; loopback only as a whole query parameter value, except browser redirect parameters: redirect_uri, return_to, returnUrl, next, continue, goto), CRLF injection (any CR/LF in the path; in the query only before a header or status line). Rule names in logs and traces: `traversal`, `dotfile`, `system-file`, `sqli`, `xss`, `php-injection`, `null-byte`, `log4shell`, `ssrf`, `crlf`. `monitor` only logs. |
| `honeypotEnabled` | bool | `true` | Scanner paths (`/wp-login.php`, `/phpmyadmin`, `/.git/config`, ...) answer 403. |
| `honeypotBanMinutes` | int | `60` | Temporary ban for a honeypot hit. Requests from browsers (`Sec-Fetch-Site`) are never banned. `0`: 403 only. |
| `honeypotPaths` | path[] | built-in list | Replace the honeypot path list. |
| `botPolicy` | object | `{}` | `{ "ai-training" \| "ai-search" \| "seo-tools" \| "search-engines": "allow" \| "block" }`. |
| `blockAIBots` | bool | `false` | v2 switch: blocks both AI categories unless `botPolicy` says otherwise. |
| `https` | object | `{ enabled: false }` | HTTPS listener: `enabled`, `port` (443), `host` (`0.0.0.0`), `minVersion` (`TLSv1.2` or `TLSv1.3`), `defaultCert` (certificate name), `originPull` (mTLS with the stored CA), `expiryAlertDays` (`[14, 7, 1]`: certificate expiry alert thresholds in days, at most 10 values 1-365; `[]` turns the alerts off). Read at startup except `expiryAlertDays`. See [https.md](https.md). |
| `acme` | object | `{ enabled: false }` | ACME HTTP-01: `enabled`, `directoryUrl` (https, Let's Encrypt production), `email`, `domains` (no wildcards, at most 50), `renewDays` (30). See [https.md](https.md). |
| `storage` | `json` or `sqlite` | `json` | Backend for sessions and statistics (read at startup); `sqlite` needs `node:sqlite`, else JSON is used. Switch with `dasiiproxy migrate-storage --to sqlite`. |
| `workers` | 1-64 | `1` | Worker processes (read at startup; restart to change). See [workers.md](workers.md). |
| `multiUser` | object | `{ enabled: false, ... }` | Multi-user mode (workspaces): `enabled` (`false`), `forcePasswordChange` (`true`: a new or reset account must set its own password at first login), `notifyAdminAccess` (`true`: tell a workspace owner when the platform owner opens the workspace's logs), `globalRateLimit` (`{ limit: 6000, window: 60000 }`: per-client safety limit above the per-workspace limits). Not part of config as code. See [workspaces.md](workspaces.md). |
| `workspaces` | object | `{ usersMayEditUpstreams: false }` | `usersMayEditUpstreams`: let workspace owners and editors change upstream targets of their routes. No switch in the dashboard. |
| `atr` | object | `{ enabled: false }` | Capacity management: `enabled`, `capacity` (512), `reservedCritical` (capacity/8, at most 64), `queueSize` (256), `maxWaitMs` (2000), `shedLowAt` (0.85), `shedNormalAt` (0.97), `eventLoopShedMs` (150), `retryAfterSeconds` (5). See [atr.md](atr.md). |
| `compression` | object | `{ enabled: false }` | gzip/brotli for clients that did not come through Cloudflare: `enabled`, `minBytes` (1024), `gzipLevel` (6), `brotliQuality` (4), `maxEventLoopDelayMs` (100; above it compression pauses). Off under attack mode. See [caching.md](caching.md). |
| `attackMode` | object | `{ enabled: false }` | Automatic attack mode, see [attack-mode.md](attack-mode.md): `enabled` (automatic detection), `sampleSeconds` (5), `minStateSeconds` (60), `calmSeconds` (300), `hotSamplesToElevate` (2), `hotSamplesToAttack` (3), `baselineHalfLifeMinutes` (30), `thresholds`, `effects`. |
| `threatScore` | object | `{ enabled: false }` | Adaptive threat scoring, see [scoring.md](scoring.md): `enabled`, `halfLifeMinutes` (30), `maxScore` (100), `signalCap` (60), `spikePer10s` (50), `weights` per signal (0-100), `policy` `{ enabled: false, warn: 30, rateLimit: 50, rateLimitPerMinute: 20, ban: 80 }`. |
| `botRulesEnabled` | bool | `true` | Switch of the built-in bot pack (`builtin:bots`). Off: no bot policy and no crawler verification. |
| `blockedCountries` | string[] | `[]` | Two-letter country codes (from `CF-IPCountry`, trusted only through Cloudflare) that get 403. Empty: the country pack is off. |
| `verifySearchBots` | bool | `true` | Verify Googlebot, Bingbot, Applebot, YandexBot and PetalBot by reverse and forward DNS; confirmed fakes get 403. |
| `allowedMethods` | string[] | GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS | Global method allow-list (405 with `Allow`). |
| `minUserAgentLength` | int 0-64 | `5` | Shorter User-Agents get 403. |
| `maxBodyBytes` | int | `104857600` | Request body limit (413), enforced while streaming. |
| `maxWebSocketsPerIp` | int | `50` | Open WebSocket connections per client IP. |
| `maintenanceMode` | bool | `false` | Global 503 page, except for whitelisted IPs and a route that points at the dashboard. |

### Logging and operations

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `enableAccessLogs` | bool | `true` | Write the access log. |
| `accessLogRetentionDays` | int | `14` | Delete older access logs. `0` keeps all. |
| `hotDomainDetect` | bool | `true` | Reload files when they change on disk. |
| `preferDefaultStaticPages` | bool | `true` | Replace upstream HTML and plain-text error bodies with the dasiiproxy pages; JSON passes through. |

### Integrations

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `enableCloudflare` | bool | `false` | Create a proxied DNS record when a route is added (skipped if one exists); delete the records dasiiproxy created when the route is removed. |
| `cfZoneId` | 32 hex | `""` | Cloudflare zone. The token (`cfApiToken`, secret) needs only `Zone.DNS:Edit` on this zone. |
| `serverPublicIp` | IPv4 | `""` | Content of the A record. Detected at start when empty. |
| `serverPublicIpv6` | IPv6 | `""` | Content of an AAAA record (optional). |
| `statusPage` | object | `{ enabled: false }` | Public status page: `enabled`, `host` (its own host name, not a route), `title`, `routes` (domains or `{ domain, label }`), `showUptime` (true). See [operations.md](operations.md#status-page). |
| `webhooks` | array | `[]` | Outbound webhooks `[{ id, url (https), enabled, events }]`, signed with `notifyWebhookSecret`. See [automation.md](automation.md). |
| `plugins` | object | `{ enabled: false, list: [] }` | Trusted plugins from `<data dir>/plugins/` (read at startup). See [automation.md](automation.md). |
| `cloudflareBanSync` | object | `{ enabled: false, mode: 'dry-run' }` | Mirror long bans into Cloudflare IP Access Rules: `enabled`, `mode` (`dry-run` or `apply`), `minMinutes` (60), `maxRules` (500), `intervalMinutes` (10). See [notifications.md](notifications.md). |
| `notifications` | object | one Discord channel | Notification center: `cooldownMinutes` (5), `digestMinutes` (60), `quietHours` `{ enabled, start, end }`, `channels` `[{ id, type: discord, telegram or webhook, enabled, events, minSeverity, chatId, url }]`. See [notifications.md](notifications.md). |
| `enableDpSessionApi` | bool | `false` | dpsession ban API; needs `dpSessionApiDomain` and a key. |
| `dpSessionApiDomain` | host | `""` | Host name the API answers on. |

## Secrets

Never put secrets in `config.json`; v2 files are migrated automatically.
Secrets live in `secrets.json` (0600) or come from the environment, which
wins and cannot be changed from the dashboard:

| Environment variable | Secret |
| --- | --- |
| `DASIIPROXY_DPSESSION_API_KEY` | dpsession API key (at least 43 characters, from `dasiiproxy gen-key`) |
| `DASIIPROXY_CF_API_TOKEN` | Cloudflare API token |
| `DASIIPROXY_TELEGRAM_BOT_TOKEN` | Telegram bot token (`123456:ABC...`) |
| `DASIIPROXY_NOTIFY_WEBHOOK_SECRET` | HMAC key for signed webhooks (16-256 characters) |
| `DASIIPROXY_DISCORD_WEBHOOK` | Discord webhook URL (`https://discord.com/api/webhooks/...`) |
| `DASIIPROXY_METRICS_TOKEN` | Bearer token for `/metrics` |
| `DASIIPROXY_ADMIN_PASSWORD` | Used once by `setup.js --non-interactive` to set the password |

## Other environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `DASIIPROXY_DATA_DIR` | code directory | Data directory. |
| `DASIIPROXY_PROXY_PORT` / `_HOST` | `80` / `0.0.0.0` | Proxy listener. |
| `DASIIPROXY_DASHBOARD_PORT` / `_HOST` | from config | Dashboard listener. |
| `DASIIPROXY_HTTPS_PORT` / `_HOST` | from config `https` | HTTPS listener (when `https.enabled`). |
| `DASIIPROXY_WORKERS` | config `workers` | Number of worker processes (1-64). |
| `DASIIPROXY_LOG_FORMAT` | `text` | `json` for one JSON object per line. |
| `DASIIPROXY_LOG_LEVEL` | `info` | `warn` or `error` to print less. |
| `DASIIPROXY_REPO`, `DASIIPROXY_REF` | this repo, `main` | `installers/linux/install.sh`, `installers/windows/install.ps1`: source and tag/branch/commit to install. |
| `DASIIPROXY_UPDATE_REPO` | `mcnkc/dasiproxyv3` | GitHub repository whose releases the Güncellemeler page lists ([updates.md](updates.md)). |
| `DASIIPROXY_INSTALL_KIND` | unset | `docker` in the image: the Güncellemeler page only reports new releases. |

## Routes (`vhosts.json`)

```json
{
  "example.com": "3000",
  "old.example.com": "maintenance",
  "api.example.com": { "port": 3001, "timeoutMs": 300000, "errorPages": "passthrough" },
  "blog.example.com": { "port": 3002, "honeypot": false }
}
```

Host names are lower-cased and the trailing dot removed. The target is
always `127.0.0.1:<port>`. Per-route options:

| Option | Values | Default | Meaning |
| --- | --- | --- | --- |
| `methods` | string[] | global | Allowed methods for this route. |
| `minUserAgentLength` | 0-64 | global | `0` allows health checks without a User-Agent. |
| `errorPages` | `replace`/`passthrough` | global | Replace upstream error pages or pass them through. |
| `frameOptions` | `DENY`/`SAMEORIGIN`/`off` | `DENY` | `X-Frame-Options` added when the upstream sends none. |
| `timeoutMs` | 1000-3600000 | 60000 | Upstream timeout (raise for long downloads or SSE). |
| `wsIdleMs` | 1000-86400000 | 600000 | WebSocket idle timeout. |
| `maxBodyBytes` | bytes | global | Body limit for this route. |
| `honeypot` | bool | `true` | `false` for sites that really serve e.g. `/wp-login.php`. |
| `upstreams` | list | `127.0.0.1:<port>` | Several upstreams, see [upstreams.md](upstreams.md). With a list, `port` may be left out. |
| `balance` | `round-robin`/`weighted`/`least-conn`/`ip-hash` | `round-robin` | How requests are spread. |
| `canary` | object | none | `{ upstream, percent (0-100), stickyBy: ip/session }` |
| `maxSocketsPerUpstream` | 1-4096 | 512 | Keep-alive socket limit per upstream. |
| `microcache` | object | off | `{ enabled, ttl (1-10 s), statuses, maxBodyBytes, staleWhileRevalidate (0-5 s), ignoreCookies, header }`, see [caching.md](caching.md). |
| `compress` | bool | `true` | `false` disables compression for this route. |
| `priority` | `critical`, `normal`, `low` | `normal` | dasiiATR priority class, see [atr.md](atr.md). |
| `maxConcurrent` | 1-100000 | none | Requests of this route in flight at once (dasiiATR). |
