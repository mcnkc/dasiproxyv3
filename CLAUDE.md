# dasiiproxy

Self-hosted reverse proxy and traffic protection for sites behind Cloudflare. Node.js >=22, CommonJS.

## Rules

- **Language:** code, comments, docs and commits are English. Everything a
  user sees (dashboard, CLI output, notifications, API errors) lives in
  `locales/tr.json` (Turkish, the reference) and `locales/en.json`, looked up
  with `t('section.key')`; a new key goes into both files (test/i18n.test.js
  checks keys and placeholders match). The `language` setting picks one.
  Exception: visitor-facing error pages are English, hard-coded in
  `scripts/build-error-pages.js` (regenerates `staticPages/*.html`).
- **Zero npm dependencies**, runtime and dev. Use Node built-ins only.
- Never render untrusted data with `innerHTML`; the lint rejects HTML sinks.
- Never commit runtime state or secrets (`config.json`, `secrets.json`, `vhosts.json`, `logs/`, ...).
- Every fix or feature comes with a test. Conventional Commits, one change per commit.

## Commands

- `npm test` - node:test, serial (helpers: `test/helpers.js`); `test/leak.test.js` must cover every route.
- `npm run lint` - syntax, DOM-sink ban, language policy (`scripts/lint.js`).
- `npm run bench` - local load test. `node server.js` - run.
- CI: lint, test, `npm audit` on Ubuntu and Windows (Node 22, 24); Docker build; installer checks; CodeQL.

## Resume protocol

Read `STATUS.md` first. After each finished task: run tests and lint, commit,
then update `STATUS.md` (Done / Next / Notes) so a new session can continue.

## Folder map

- `server.js` entry (cluster supervisor when `workers` > 1); `src/app.js` wiring.
- `src/proxy/` pipeline (ordered checks), forwarder, WAF, cache, dasiiATR, upstreams, health.
- `src/rules/` rule engine, built-in packs, schema, versioned store.
- `src/security/` client IP, bans, rate limit, bots, threat score, attack mode.
- `src/admin/` dashboard server, sessions and CSRF, password, TOTP, API tokens, audit.
- `src/config/` settings (`config.json` + `secrets.json`, env overrides), vhosts, config as code.
- `src/storage/` adapter for sessions and stats (JSON default, `node:sqlite` optional).
- `src/workspaces/` multi-user mode: registry, runtime (stores per workspace), repository (only code building workspace paths). Routes and roles: `src/admin/routes.js`; after changing it run `node scripts/openapi-sync.js`.
- `src/integrations/`, `src/tls/`, `src/cluster/`, `src/plugins/`, `src/status/`, `src/stats/`, `src/logging/`, `src/sessions/`, `src/cli/`, `src/util/`.
- `public/`, `dashboard.html` dashboard UI; `bin/` CLI; `sdk/`; `docs/`; `test/`; `scripts/`; `staticPages/` (generated).
