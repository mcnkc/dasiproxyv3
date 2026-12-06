# Notifications and Cloudflare sync

## Notification center

Alerts go to channels listed in `notifications.channels`. Without that list
there is one Discord channel for every event (the v3.0 behaviour).

```json
{
    "notifications": {
        "cooldownMinutes": 5,
        "digestMinutes": 60,
        "quietHours": { "enabled": true, "start": 23, "end": 7 },
        "channels": [
            { "id": "discord", "type": "discord", "events": ["*"], "minSeverity": "critical" },
            { "id": "ops", "type": "telegram", "chatId": "-1001234567890", "events": ["attack.*", "upstream.*"] },
            { "id": "siem", "type": "webhook", "url": "https://siem.example.com/hooks/dasii", "events": ["*"] }
        ]
    }
}
```

| Type | Needs | Notes |
| --- | --- | --- |
| `discord` | secret `discordWebhook` | critical alerts mention `@here` |
| `telegram` | secret `telegramBotToken`, `chatId` | plain text message via the Bot API |
| `webhook` | `url` (https), secret `notifyWebhookSecret` (optional) | JSON `{ event, severity, domain, time, title, body, fields }` |

Webhook signature: `X-Dasii-Timestamp` (Unix seconds) and
`X-Dasii-Signature: sha256=<hex>` where the HMAC-SHA256 key is
`notifyWebhookSecret` and the message is `<timestamp>.<raw body>`. Reject
old timestamps to stop replays.

Events and severity:

| Event | Severity |
| --- | --- |
| `upstream.down`, `attack.started`, `attack.escalated`, `certs.expired` | critical |
| `attack.elevated`, `cloudflare.drift`, `certs.expiring` | warning |
| `upstream.up`, `attack.ended` | info (sent only after their opener) |

Rules shared by all channels:

- `events`: codes or prefixes (`attack.*`, `*`); `minSeverity`: `info`,
  `warning` or `critical`.
- Dedup: one alert per event and domain per `cooldownMinutes`.
- Quiet hours (in the dashboard time zone): only critical alerts go out;
  the rest are held and summarised in a digest when quiet hours end or
  every `digestMinutes` (0: only at the end of quiet hours).
- "Test gönder" (Entegrasyonlar) or `POST /api/v1/notify/test { channel }`
  sends a test message to one channel, ignoring the routing.
- In cluster mode only the leader sends alerts.

`certs.expiring` and `certs.expired` fire once per certificate and
threshold (`https.expiryAlertDays`, default 14, 7 and 1 days left), not
once per cooldown; see "Expiry alerts" in [https.md](https.md).

## Cloudflare ban sync

Long bans can be mirrored into the zone's IP Access Rules (mode block), so
attackers are stopped at Cloudflare. Off by default; in **dry-run** mode
(default) dasiiproxy only computes the drift and sends a
`cloudflare.drift` alert.

```json
{ "cloudflareBanSync": { "enabled": true, "mode": "dry-run", "minMinutes": 60, "maxRules": 500, "intervalMinutes": 10 } }
```

- Synced: bans without expiry and bans with at least `minMinutes` left,
  longest-lived first, at most `maxRules`.
- Only rules whose notes start with `dasiiproxy` are created or deleted;
  rules made by hand are counted as "foreign" and never touched.
- Cloudflare accepts single IPs and ranges /16, /24 (IPv4) and /32, /48,
  /64 (IPv6); other ranges are reported as skipped.
- In `apply` mode every run creates missing rules and deletes owned rules
  whose ban is gone, at most 100 changes per run.
- The token needs `Zone.Firewall Services:Edit` in addition to DNS.
- `GET /api/v1/cloudflare/bans` shows the last plan;
  `POST /api/v1/cloudflare/bans/sync { apply }` runs one now.

## DNS status

`GET /api/v1/cloudflare/dns` checks every route's A/AAAA records without
changing anything: `ok`, `missing`, `differs` (other IP), `proxiedOff`,
`foreign` (made by hand), `failed`, `off` (Cloudflare integration off).
`POST /api/v1/cloudflare/dns/sync { domain }` creates or fixes the records
dasiiproxy owns. The Entegrasyonlar page shows the list with a fix button.

A catch-all route (`catchAll`) also gets a `*.<domain>` wildcard record with
the same settings (A/AAAA to the server IPs, proxied). It is created when
catch-all is turned on, when the route is saved or synced, and deleted when
catch-all is turned off or the route is removed. Like every other record it
is dasiiproxy's only if it carries the dasiiproxy comment: a wildcard made by
hand is reported as `foreign` and never changed or deleted. The status of a
catch-all route has `wildcard: { name, state, records }`; the route's own
`state` stays the state of its own records.

- Created or deleted from the dashboard and API switches (Domainler dialog,
  `POST /api/v1/routes/upstreams`), route save, Fix and route removal; a
  config-as-code apply does not touch DNS (use Fix afterwards).
- Only the workspace owner (or the platform owner) writes DNS this way, as
  with Fix. An editor allowed to edit upstreams can switch catch-all; the
  wildcard then shows as `missing` until the owner fixes it.
- A name with any hand-made A, AAAA or CNAME record is left alone entirely
  (every wanted type reports `foreign`): adding the missing AAAA next to a
  hand-made A would split IPv4 and IPv6 visitors.
- On a route that is itself a subdomain (`app.example.com`) the wildcard
  `*.app.example.com` is outside Cloudflare's free Universal SSL
  certificate (the zone apex and `*.example.com` only): visitors get a TLS
  error unless the zone has Advanced Certificate Manager or Total TLS. The
  dialog warns about it.
