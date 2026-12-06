# HTTPS listener and certificates

Off by default. With `"https": { "enabled": true }` dasiiproxy also listens
on port 443 (`https.port`, `DASIIPROXY_HTTPS_PORT`) and proxies exactly like
the HTTP listener. Use it for Cloudflare SSL mode **Full** or **Full
(strict)**. Listener settings are read at startup; certificates reload live.

```json
{ "https": { "enabled": true, "port": 443, "minVersion": "TLSv1.2", "defaultCert": "main", "originPull": false } }
```

## Certificates

Certificates live in `<data dir>/certs/<name>.crt` and `<name>.key` (PEM;
keys are written 0600 and never shown in the dashboard or API). Add them on
the **Sertifikalar** page or with `POST /api/v1/certs { name, cert, key }`;
dropping files into the directory works too (reloaded within a second).

- Each pair is checked: parseable, key matches, not expired, has names.
- SNI picks the most specific certificate: exact name, then `*.parent`
  (one label), then `https.defaultCert`, then any valid one.
- With no certificate at all the listener uses an in-memory self-signed
  certificate (Cloudflare "Full" accepts it; "Full (strict)" does not).

**Cloudflare Origin Certificate:** create it in the Cloudflare dashboard
(SSL/TLS, Origin Server), then paste certificate and key into the import
form. The list marks it "Cloudflare Origin". Creating one through the API
is not implemented (it needs an Origin CA key).

## Expiry alerts

Every stored certificate (imported, dropped into `certs/` or issued by
ACME) is checked hourly, and 30 seconds after start. When one has at most
as many days left as a threshold in `https.expiryAlertDays` (default
`[14, 7, 1]`) a `certs.expiring` notification (warning) goes out; when it
has expired, `certs.expired` (critical). The message names the
certificate, the names it covers, the days left and the end date.

In `config.json` (an excerpt: through the settings API or CLI send the
whole `https` object, which replaces the stored one):

```json
{ "https": { "expiryAlertDays": [30, 14, 7, 1] } }
```

- Each threshold fires once per certificate. A certificate first seen
  with 5 days left gets only the 7-day alert, not the 14-day one.
- The levels already sent are kept in `<data dir>/cert-alerts.json`
  (certificate name, fingerprint, level), so a restart does not repeat
  them. A replaced or renewed certificate (new fingerprint) starts over; a
  removed one is forgotten.
- An alert that no channel took (no channel configured, filtered out,
  notifier cooldown) is tried again at the next check. A warning is not
  queued for the quiet-hours digest (which only counts alerts): it goes
  out with its details at the first check after quiet hours. "Delivered"
  means handed to a channel, not confirmed by it.
- On the last day the message says 1 day left (days begun, not whole).
- `[]` turns the alerts off. The setting takes effect without a restart.
- ACME certificates are normally renewed `acme.renewDays` (30) days ahead,
  so an alert for one means renewal keeps failing, or that an old
  `acme-*` certificate stayed in the store after `acme.domains` changed
  (remove it on the HTTPS page).
- A certificate whose names all belong to one workspace's routes (the
  rule workspace owners import certificates by) alerts that workspace's
  notification channels; every other one the platform's. In cluster mode
  only the leader checks. See [notifications.md](notifications.md) for
  routing.

## Authenticated Origin Pulls (mTLS)

With `https.originPull: true` only TLS clients presenting a certificate
signed by the stored CA (`certs/origin-pull-ca.pem`, saved on the
Sertifikalar page or `POST /api/v1/certs/origin-pull-ca { pem }`) get
through; every SNI certificate checks it. If origin pulls are on but no CA
is stored, the HTTPS listener does not start (fail closed).

Which CA to store decides what this proves:

- **Your own CA (recommended).** Create a client certificate and CA, upload
  the certificate to Cloudflare as a zone-level (or per-hostname)
  Authenticated Origin Pulls certificate, and store that CA here. Only your
  zone can then connect.
- **Cloudflare's shared origin-pull CA.** Every Cloudflare account presents
  the same certificate, so it only proves "some Cloudflare zone", not
  yours; see the note under step 1 of [security.md](security.md).

Either way, close port 80 (HTTP has no client certificate), or use a
Cloudflare Tunnel instead.

## ACME (HTTP-01)

```json
{ "acme": { "enabled": true, "email": "ops@example.com", "domains": ["example.com", "www.example.com"], "renewDays": 30 } }
```

dasiiproxy requests one certificate for `domains` from
`acme.directoryUrl` (Let's Encrypt production by default), answering the
CA's `/.well-known/acme-challenge/` requests on the HTTP listener (all
cluster workers answer). The certificate is stored as `acme-<first
domain>` and renewed when fewer than `renewDays` days are left (checked
every 12 hours, by the leader in cluster mode). "Şimdi al" on the
Sertifikalar page or `POST /api/v1/certs/acme` requests one at once.

Requirements: the domains resolve to this server (or to Cloudflare, which
must pass `/.well-known/acme-challenge/` through over HTTP). Wildcards need
DNS-01 and are refused. The account key is `certs/acme-account.key`.

This client is tested against a mock CA only; see the v3.1 report.
