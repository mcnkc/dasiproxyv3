# Contributing

## Setup

```sh
npm ci
npm test
npm run lint
```

Node.js 22 or newer. The project has no runtime dependencies; please keep it
that way. A new dependency needs a one-line justification in the pull request.

## Rules

- One change per commit, Conventional Commits style (`fix(proxy): ...`).
- Every fix or feature comes with a test (`node:test`, see `test/helpers.js`
  for a fake upstream and an app started on random ports).
- Code, comments, commits and docs are English. Everything a user sees
  (dashboard, CLI output, notifications, API errors) lives in
  `locales/tr.json` (Turkish, the reference) and `locales/en.json`; look it
  up with `t('section.key')`. Add a new key to both files with the same
  `{{placeholders}}`; `test/i18n.test.js` fails otherwise. `npm run lint` fails
  on Turkish text in code and on literal CLI or API error strings.
  Exception: the visitor-facing error pages (`staticPages/*.html`) are
  English; their text is hard-coded in `scripts/build-error-pages.js`, which
  regenerates the pages.
- Never render untrusted data with `innerHTML`; use DOM APIs. The lint
  rejects HTML string sinks.
- Never commit secrets or runtime state (`config.json`, `secrets.json`,
  `vhosts.json`, `blacklist.json`, `dpsessions.json`, `logs/`).

## Layout

| Path | Content |
| --- | --- |
| `src/proxy/` | request pipeline, forwarder, WAF, microcache, dasiiATR, upstream balancing and health |
| `src/rules/` | rule engine, built-in packs, schema, versioned store |
| `src/security/` | client IP resolution, bans, rate limiter, bots |
| `src/config/` | settings (schema-validated), vhosts |
| `src/admin/` | dashboard server, auth, sessions, TOTP |
| `src/sessions/` | dpsession API |
| `src/logging/` | logger, access log |
| `src/storage/` | storage adapter for sessions and statistics (JSON, `node:sqlite`) |
| `src/integrations/` | Cloudflare (DNS, ban sync), notifier, outbound webhooks |
| `src/tls/` | HTTPS listener, certificates, DER, ACME |
| `src/cluster/` | worker supervisor (`node:cluster`) |
| `src/plugins/` | trusted plugin loader |
| `src/status/` | public status page |
| `src/workspaces/` | workspaces, users, roles; the repository layer (the only code that builds workspace file paths) |
| `public/`, `dashboard.html` | dashboard UI |
| `bin/` | CLI |
| `bench/` | load tests |
