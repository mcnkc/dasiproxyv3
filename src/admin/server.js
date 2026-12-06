'use strict';

// Dashboard HTTP server: static UI plus the admin JSON API.
// Every /api route except session/login needs a valid session cookie, and
// every state-changing route also needs the session's CSRF token.
//
// Routes and who may call them are declared in routes.js. This file
// authenticates, authorizes from that table and dispatches:
//   public, account   handlers below (login, password, 2FA)
//   workspace         handlers.js, built per workspace from a bundle
//   manage            management.js (workspaces, users, members)

const http = require('http');
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const { t, dictionary, LOCALES, DEFAULT_LOCALE } = require('../i18n');
const { canonicalIp } = require('../security/ip');
const { safeEqual } = require('../sessions/api');
const { RuleError } = require('../rules/schema');
const { ValidationError } = require('../config/settings');
const { hashPassword, verifyPassword, passwordProblem } = require('./password');
const { generateSecret, verifyTotp, otpauthUrl } = require('./totp');
const { HttpError, readBody } = require('./http');
const { createHandlers } = require('./handlers');
const { defaultBundle, workspaceBundle } = require('./bundles');
const { createManagement } = require('./management');
const { resolve, pathKnown, DEFAULT_MEMBER_DENIED } = require('./routes');
const { OWNER_USER, DEFAULT_WORKSPACE, isWorkspaceId } = require('../workspaces/ids');
const { roleAtLeast, avatarOf } = require('../workspaces/registry');

// Multi-user API: answers 404 while multiUser.enabled is false.
const MULTI_USER_PREFIXES = ['/api/v1/workspaces', '/api/v1/users', '/api/v1/platform', '/api/v1/me'];
const isMultiUserPath = (p) => MULTI_USER_PREFIXES.some((x) => p === x || p.startsWith(`${x}/`));
// What a signed-in user who is not the platform owner may call outside a
// workspace; everything else on the legacy paths belongs to the owner.
const ACCOUNT_ROUTES = new Set(['POST /api/logout', 'POST /api/password', 'POST /api/2fa/setup', 'POST /api/2fa/enable', 'POST /api/2fa/disable', 'GET /api/v1/me']);
// Still allowed while a first-login password change is pending.
const PASSWORD_CHANGE_ROUTES = new Set(['POST /api/logout', 'POST /api/password', 'GET /api/v1/me']);
const LOOPBACK = new Set(['127.0.0.1', '::1']);

// Only these body fields reach the audit log; passwords, codes and tokens never do.
const AUDIT_FIELDS = ['ip', 'domain', 'port', 'target', 'reason', 'durationMinutes', 'id', 'version', 'enabled', 'mode', 'action', 'balance', 'prefix', 'username', 'role', 'status', 'name', 'workspaceId', 'tag', 'check', 'auto'];
function auditDetail(key, body, result) {
    if (!body || typeof body !== 'object') return null;
    if (key === 'POST /api/config') return { keys: Object.keys(body) };
    // A ban import: the outcome, never the file.
    if (key === 'POST /api/bans/import' && result) {
        const out = {};
        for (const f of ['mode', 'format', 'total', 'added', 'removed', 'skipped', 'invalid', 'duplicates']) out[f] = result[f];
        return out;
    }
    // The name of a secret, never its value.
    if (key === 'POST /api/v1/secrets') return { name: String(body.name || '').slice(0, 60) };
    const out = {};
    for (const f of AUDIT_FIELDS) if (body[f] !== undefined) out[f] = typeof body[f] === 'string' ? body[f].slice(0, 200) : body[f];
    return Object.keys(out).length ? out : null;
}

const STATIC_FILES = {
    '/': { file: 'dashboard.html', type: 'text/html; charset=utf-8' },
    '/assets/dashboard.css': { file: 'public/dashboard.css', type: 'text/css; charset=utf-8' },
    '/assets/dashboard.js': { file: 'public/dashboard.js', type: 'text/javascript; charset=utf-8' },
    '/assets/rules-form.js': { file: 'public/rules-form.js', type: 'text/javascript; charset=utf-8' },
    '/assets/password-gen.js': { file: 'public/password-gen.js', type: 'text/javascript; charset=utf-8' },
    '/assets/tr.json': { file: 'locales/tr.json', type: 'application/json; charset=utf-8' },
    '/assets/en.json': { file: 'locales/en.json', type: 'application/json; charset=utf-8' },
    // The dictionary of the configured language (what the dashboard loads).
    '/assets/locale.json': { locale: true, type: 'application/json; charset=utf-8' },
    '/assets/icon.svg': { file: 'public/icon.svg', type: 'image/svg+xml' },
};

// Dashboard page policy: same-origin scripts and styles only, no inline
// script or style, no third-party requests (fonts are local or system).
// Images may also come from https: a user's own profile picture is a link
// the browser loads (multi-user mode); nothing else loads remote images.
const CSP = [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' https:",
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
].join('; ');

function createDashboardServer(deps) {
    const { settings, auth, lists, vhosts, dpSessions, log, metrics, logsDir, assetsDir, ipResolver } = deps;
    const cfg = () => settings.get();
    let warnedInsecure = false;
    const registry = deps.registry;
    const accounts = deps.accounts;
    if (!registry || !accounts) throw new Error('the dashboard server needs the workspace registry and accounts');
    const multiUserOn = () => Boolean(cfg().multiUser && cfg().multiUser.enabled === true);

    // Password hash and TOTP secret of the signed-in user. The platform
    // owner's live in secrets.json, as in single-user mode.
    function credentialsOf(session) {
        if (!session || !session.userId || session.userId === OWNER_USER) return { passwordHash: cfg().dashboardPasswordHash, totpSecret: cfg().totpSecret || null };
        return registry.credentials(session.userId) || { passwordHash: '', totpSecret: null };
    }
    function storePassword(session, hash) {
        if (session.userId === OWNER_USER) settings.setSecret('dashboardPasswordHash', hash);
        else registry.setPassword(session.userId, hash, { mustChangePassword: false });
    }
    function storeTotp(session, secret) {
        if (session.userId === OWNER_USER) settings.setSecret('totpSecret', secret);
        else registry.setTotp(session.userId, secret);
    }
    // The session of this request, or null. Sessions of other users only
    // count while multi-user mode is on and the account is active.
    function sessionOf(req) {
        const s = auth.getSession(req);
        if (!s || s.userId === OWNER_USER) return s;
        if (!multiUserOn()) return null;
        const user = registry.getUser(s.userId);
        return user && user.status === 'active' ? s : null;
    }

    function clientIp(req) {
        return ipResolver.resolve(req).ip || 'unknown';
    }

    // A connection made on the machine itself, not relayed by anything:
    // the socket peer is loopback and no forwarding header is present.
    function directLoopback(req) {
        const relayed = req.headers['x-forwarded-for'] || req.headers['cf-connecting-ip'] || req.headers.forwarded || req.headers['x-real-ip'];
        return !relayed && LOOPBACK.has(canonicalIp(req.socket.remoteAddress));
    }

    // Per-workspace series for the platform's /metrics. The only label is
    // the workspace id (at most 200 values); never a host, IP or URL.
    function workspaceMetrics() {
        const list = deps.workspaces ? deps.workspaces.list() : [];
        if (!list.length) return '';
        const series = [
            ['dasii_workspace_requests_total', 'counter', 'Requests received for hosts of the workspace.', (m) => m.totals.requests],
            ['dasii_workspace_blocked_total', 'counter', 'Requests rejected for hosts of the workspace.', (m) => m.totals.blocked],
            ['dasii_workspace_proxied_total', 'counter', 'Requests forwarded for hosts of the workspace.', (m) => m.totals.proxied],
            ['dasii_workspace_errors_total', 'counter', '5xx answers for hosts of the workspace.', (m) => m.totals.errors],
        ];
        const snaps = list.map((rt) => [rt.id, rt.metrics.snapshot(), rt]);
        const lines = [];
        for (const [name, type, help, pick] of series) {
            lines.push(`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`);
            for (const [id, m] of snaps) lines.push(`${name}{workspace="${id}"} ${pick(m) || 0}`);
        }
        lines.push('# HELP dasii_workspace_in_flight Requests being forwarded for the workspace.', '# TYPE dasii_workspace_in_flight gauge');
        for (const [id, , rt] of snaps) lines.push(`dasii_workspace_in_flight{workspace="${id}"} ${rt.inFlight()}`);
        return lines.join('\n') + '\n';
    }

    // /metrics: a dashboard session, Bearer metricsToken, or a direct local
    // scraper. Requests relayed by the proxy (a vhost pointing at the
    // dashboard) arrive from loopback too, but always carry X-Forwarded-For.
    function metricsAllowed(req) {
        const relayed = req.headers['x-forwarded-for'] || req.headers['cf-connecting-ip'] || req.headers.forwarded;
        if (!relayed && cfg().metricsAllowLoopback !== false && LOOPBACK.has(canonicalIp(req.socket.remoteAddress))) return true;
        // /metrics covers the whole platform: a dashboard session counts only
        // when it is the platform owner's.
        const s = sessionOf(req);
        if (s && s.userId === OWNER_USER) return true;
        const token = cfg().metricsToken;
        const m = /^Bearer\s+(\S+)$/i.exec(String(req.headers.authorization || ''));
        return Boolean(token && m && safeEqual(m[1], token));
    }

    function secureCookie(req) {
        const mode = cfg().dashboardCookieSecure;
        if (mode === true || mode === false) return mode;
        if (req.socket.encrypted) return true;
        const peer = canonicalIp(req.socket.remoteAddress);
        const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
        if (proto === 'https' && LOOPBACK.has(peer)) return true;
        if (!LOOPBACK.has(peer) && !warnedInsecure) {
            warnedInsecure = true;
            log.warn('[DASHBOARD] login over plain HTTP from a remote address; use HTTPS or an SSH tunnel');
        }
        return false;
    }

    function send(res, status, body, headers = {}) {
        res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
        res.end(JSON.stringify(body));
    }

    function fail(res, err) {
        if (err instanceof HttpError) {
            // Close the connection after an oversized body instead of reading it all.
            const extra = err.status === 413 ? { Connection: 'close' } : {};
            return send(res, err.status, { error: err.message, code: err.code, ...(Array.isArray(err.details) ? { details: err.details.slice(0, 50) } : {}) }, extra);
        }
        if (err instanceof RuleError) {
            const status = err.code === 'rule.notFound' || err.code === 'rule.version.notFound' ? 404 : 400;
            const key = err.code === 'rule.notFound' ? 'errors.rules.notFound' : err.code === 'rule.version.notFound' ? 'errors.rules.versionNotFound' : 'errors.rules.invalid';
            return send(res, status, { error: t(key, { path: err.path, code: err.code }), code: err.code, path: err.path });
        }
        if (err instanceof ValidationError) {
            return send(res, 400, { error: t('errors.validation', { field: err.field }), code: 'validation', field: err.field });
        }
        log.error('[DASHBOARD ERROR]', err && err.stack ? err.stack : err);
        return send(res, 500, { error: 'Internal error', code: 'internal' });
    }

    // The dashboard language (`language` setting, validated against LOCALES).
    const uiLanguage = () => (LOCALES.includes(cfg().language) ? cfg().language : DEFAULT_LOCALE);

    function serveStatic(req, res, entry) {
        // The strings of the configured language, Turkish filling any gap.
        if (entry.locale) {
            const lang = uiLanguage();
            res.writeHead(200, { 'Content-Type': entry.type, 'Cache-Control': 'no-store', 'Content-Language': lang });
            return res.end(req.method === 'HEAD' ? undefined : JSON.stringify(dictionary(lang)));
        }
        fs.readFile(path.join(assetsDir, entry.file), (err, content) => {
            if (err) {
                res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
                return res.end('not found');
            }
            const headers = { 'Content-Type': entry.type, 'Cache-Control': 'no-store' };
            if (entry.type.startsWith('text/html')) {
                headers['Content-Security-Policy'] = CSP;
                const lang = uiLanguage();
                headers['Content-Language'] = lang;
                content = content.toString('utf8').replace(/<html lang="[a-z-]*"/i, `<html lang="${lang}"`);
            }
            res.writeHead(200, headers);
            res.end(req.method === 'HEAD' ? undefined : content);
        });
    }

    // ---- route handlers: (ctx) => result object or throw HttpError ----
    // First-run wizard: while no password is set, POST /api/setup with the
    // one-time code from <dataDir>/setup-token sets the password (and
    // optionally the time zone and the first route) and logs in.
    function setupCode() {
        if (!deps.setupTokenFile) return null;
        try {
            return fs.readFileSync(deps.setupTokenFile, 'utf8').trim() || null;
        } catch {
            return null;
        }
    }

    const publicRoutes = {
        'GET /api/setup': () => ({ needed: !cfg().dashboardPasswordHash, codeFile: !cfg().dashboardPasswordHash && deps.setupTokenFile ? path.basename(deps.setupTokenFile) : null }),
        'POST /api/setup': async ({ req, res, ip }) => {
            if (cfg().dashboardPasswordHash) throw new HttpError(409, 'setup.done', t('errors.setup_done'));
            const wait = auth.lockedFor(ip, { exempt: false });
            if (wait > 0) throw new HttpError(429, 'auth.locked', t('auth.tooManyAttempts', { minutes: Math.ceil(wait / 60000) }));
            const ticket = auth.reserveAttempt(ip);
            const body = await readBody(req);
            const code = setupCode();
            const given = Buffer.from(String(body.code || ''));
            const want = Buffer.from(code || '');
            // Constant-time compare; no code file means the wizard is closed.
            const ok = Boolean(code) && given.length === want.length && crypto.timingSafeEqual(given, want);
            if (!ok) {
                log.warn('[SETUP] wrong setup code from', ip);
                throw new HttpError(401, 'setup.code', t('errors.setup_code'));
            }
            const problem = passwordProblem(body.password);
            if (problem) {
                auth.releaseAttempt(ticket);
                throw new HttpError(400, 'password.weak', t('cli.passwordWeak', { reason: t(problem) }));
            }
            const patch = {};
            if (body.timezone !== undefined && body.timezone !== '') patch.timezone = body.timezone;
            if (Object.keys(patch).length) {
                try {
                    settings.update(patch);
                } catch (e) {
                    auth.releaseAttempt(ticket);
                    throw new HttpError(400, 'setup.timezone', t('errors.setup_timezone'));
                }
            }
            if (body.route && body.route.domain) {
                const r = vhosts.set(body.route.domain, body.route.port);
                if (!r.ok) {
                    auth.releaseAttempt(ticket);
                    throw new HttpError(400, 'setup.route', t('errors.setup_route'));
                }
                vhosts.save();
                if (deps.onVhostAdded) deps.onVhostAdded(r.host);
            }
            settings.setSecret('dashboardPasswordHash', await hashPassword(body.password));
            fs.rmSync(deps.setupTokenFile, { force: true });
            auth.releaseAttempt(ticket);
            auth.recordSuccess(ip);
            const { token, session } = auth.createSession();
            res.setHeader('Set-Cookie', auth.cookieHeader(token, { secure: secureCookie(req) }));
            log.info('[SETUP] first-run setup completed from', ip);
            return { success: true, csrfToken: session.csrf };
        },
        'GET /api/session': ({ session }) => ({
            authenticated: Boolean(session),
            csrfToken: session ? session.csrf : null,
            passwordSet: Boolean(cfg().dashboardPasswordHash),
            totpEnabled: Boolean(session ? credentialsOf(session).totpSecret : cfg().totpSecret),
            // Only whether the login form needs a user name; nothing about accounts.
            ...(multiUserOn() ? { multiUser: true, ...(session ? { user: me(session) } : {}) } : {}),
        }),

        'POST /api/login': async ({ req, res, ip }) => {
            // The installation-wide lock is a single-user device; in multi-user
            // mode the per-user lock replaces it.
            const trusted = LOOPBACK.has(ip) || lists.isWhitelisted(ip);
            const exempt = multiUserOn() || trusted;
            const wait = auth.lockedFor(ip, { exempt });
            if (wait > 0) {
                const minutes = Math.ceil(wait / 60000);
                throw new HttpError(429, 'auth.locked', t('auth.tooManyAttempts', { minutes }));
            }
            const hash = cfg().dashboardPasswordHash;
            if (!hash) throw new HttpError(409, 'auth.passwordNotSet', t('auth.passwordNotSet'));
            // Count the attempt now, before any await; only a full success
            // (password and TOTP) clears this IP's failure history.
            const on = multiUserOn();
            const badCode = on ? 'auth.invalidCredentials' : 'auth.invalidPassword';
            // Multi-user mode counts failures per user name instead of for the
            // whole installation, so one user cannot lock the others out.
            const ticket = auth.reserveAttempt(ip, { account: !on });
            const body = await readBody(req);
            // With the mode on, a login without a user name is the owner's and
            // is counted under the owner's name like any other, so the
            // per-user lock cannot be sidestepped by leaving the name out.
            // Every login takes the same path: no name means the owner's name.
            // A name other than the owner's is only accepted while multi-user
            // mode is on. Every failure gets the same answer and costs the
            // same work. The per-user counter runs only in multi-user mode
            // (single-user mode keeps the v3.1 installation-wide counter),
            // and only a direct local connection (SSH tunnel, console) gets
            // past a per-user lock.
            const username = typeof body.username === 'string' && body.username.trim() !== '' ? body.username : accounts.ownerName();
            const who = await accounts.verify(username, String(body.password || ''), { exempt: directLoopback(req), track: on });
            if (!who.ok || (!on && who.userId !== OWNER_USER)) {
                log.warn('[LOGIN] failed from', ip);
                throw new HttpError(401, badCode, t(badCode));
            }
            if (who.totpSecret) {
                // A missing code after a correct password is not a guess.
                if (!body.totp) {
                    // Correct password, no code yet: undo only this attempt.
                    auth.releaseAttempt(ticket);
                    throw new HttpError(401, 'auth.totpRequired', t('auth.totpRequired'));
                }
                if (!auth.acceptTotpCounter(verifyTotp(who.totpSecret, String(body.totp)), who.userId)) {
                    throw new HttpError(401, 'auth.invalidTotp', t('auth.invalidTotp'));
                }
            }
            auth.releaseAttempt(ticket);
            auth.recordSuccess(ip);
            if (on) accounts.success(username);
            const mustChange = who.userId !== OWNER_USER && who.mustChangePassword === true && cfg().multiUser.forcePasswordChange !== false;
            const { token, session } = auth.createSession({ userId: who.userId, mustChangePassword: mustChange });
            res.setHeader('Set-Cookie', auth.cookieHeader(token, { secure: secureCookie(req) }));
            log.info('[LOGIN] success from', ip);
            return { success: true, csrfToken: session.csrf, ...(mustChange ? { mustChangePassword: true } : {}) };
        },
    };

    const routes = {
        'POST /api/logout': ({ req, res, session }) => {
            auth.destroySession(session);
            res.setHeader('Set-Cookie', auth.clearCookieHeader({ secure: secureCookie(req) }));
            return { success: true };
        },

        'POST /api/password': async ({ req, res, session }) => {
            const body = await readBody(req);
            const ok = await verifyPassword(String(body.currentPassword || ''), credentialsOf(session).passwordHash);
            if (!ok) throw new HttpError(401, 'auth.invalidPassword', t('auth.invalidPassword'));
            const problem = passwordProblem(body.newPassword);
            if (problem) throw new HttpError(400, 'password.weak', t('cli.passwordWeak', { reason: t(problem) }));
            // A forced change must really change it.
            if (session.mustChangePassword && body.newPassword === body.currentPassword) throw new HttpError(400, 'password.same', t('errors.password_same'));
            storePassword(session, await hashPassword(body.newPassword));
            // Changing the password ends every other session of this user.
            auth.destroyUser(session.userId);
            const { token, session: fresh } = auth.createSession({ userId: session.userId });
            res.setHeader('Set-Cookie', auth.cookieHeader(token, { secure: secureCookie(req) }));
            return { success: true, csrfToken: fresh.csrf };
        },

        'POST /api/2fa/setup': ({ session }) => {
            session.pendingTotp = generateSecret();
            return { secret: session.pendingTotp, otpauthUrl: otpauthUrl(session.pendingTotp) };
        },
        'POST /api/2fa/enable': async ({ req, session }) => {
            const body = await readBody(req);
            const counter = session.pendingTotp ? verifyTotp(session.pendingTotp, String(body.code || '')) : null;
            if (!auth.acceptTotpCounter(counter, session.userId)) {
                throw new HttpError(400, 'auth.invalidTotp', t('auth.invalidTotp'));
            }
            storeTotp(session, session.pendingTotp);
            delete session.pendingTotp;
            return { success: true };
        },
        'POST /api/2fa/disable': async ({ req, session }) => {
            const body = await readBody(req);
            const cred = credentialsOf(session);
            const ok = await verifyPassword(String(body.password || ''), cred.passwordHash);
            if (!ok) throw new HttpError(401, 'auth.invalidPassword', t('auth.invalidPassword'));
            if (cred.totpSecret && !auth.acceptTotpCounter(verifyTotp(cred.totpSecret, String(body.code || '')), session.userId)) {
                throw new HttpError(401, 'auth.invalidTotp', t('auth.invalidTotp'));
            }
            storeTotp(session, null);
            return { success: true };
        },

    };

    // Everything that works on a workspace's data lives in handlers.js and
    // is built once per workspace, from a bundle that holds that workspace's
    // stores and nothing else.
    const defaultHandlers = createHandlers(defaultBundle(deps), { log });
    const built = new Map(); // workspace id -> { rt, handlers }
    function handlersFor(workspaceId, rt) {
        if (!rt) return defaultHandlers;
        let b = built.get(workspaceId);
        // A workspace that was deleted and made again is a new runtime.
        if (!b || b.rt !== rt) {
            b = { rt, handlers: createHandlers(workspaceBundle(rt, deps), { log }) };
            built.set(workspaceId, b);
            for (const id of built.keys()) if (!deps.workspaces.get(id)) built.delete(id);
        }
        return b.handlers;
    }
    const management = registry && deps.workspaces ? createManagement(deps, { me, secureCookie }) : {};

    // Platform-owner access to another workspace: appended to that
    // workspace's admin access log (shown to its owner) and to the platform
    // audit log. Nothing in the API can edit or delete these entries.
    function recordAdminAccess(rt, ip, entry, url) {
        const query = url.search ? url.search.slice(0, 200) : undefined;
        const p = entry.wsPath || entry.path.replace('/api/v1/workspaces/{id}', '') || '/';
        const actor = registry.getUser(OWNER_USER).username;
        rt.adminAccess.record('admin.access', ip, { actor, method: entry.method, path: p, ...(query ? { query } : {}) });
        deps.audit.record('admin.access', ip, { workspace: rt.id, method: entry.method, path: p });
        if (deps.onAdminAccess) deps.onAdminAccess(rt, { actor, method: entry.method, path: p, query });
    }

    // Who is signed in and which workspaces they may open. A user sees only
    // their own workspaces; the platform owner sees all of them.
    function me(session) {
        const user = registry.getUser(session.userId);
        const isOwner = session.userId === OWNER_USER;
        const brief = (w, role) => ({ id: w.id, name: w.name, slug: w.slug, status: w.status, role });
        const mine = isOwner
            ? registry.listWorkspaces().map((w) => brief(w, 'platform'))
            : registry
                  .membershipsOf(session.userId)
                  .map((m) => [registry.getWorkspace(m.workspaceId), m.role])
                  .filter(([w]) => w)
                  .map(([w, role]) => brief(w, role));
        return { username: user.username, avatarUrl: avatarOf(user), isPlatformAdmin: isOwner, mustChangePassword: Boolean(session.mustChangePassword), twoFactor: Boolean(credentialsOf(session).totpSecret), workspaces: mine };
    }

    function originAllowed(req) {
        const origin = req.headers.origin;
        if (!origin) return true; // same-origin fetches from older browsers, CLI tools
        try {
            return new URL(origin).host === req.headers.host;
        } catch {
            return false;
        }
    }

    async function handle(req, res) {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Frame-Options', 'DENY');
        res.setHeader('Referrer-Policy', 'no-referrer');

        let url;
        try {
            url = new URL(req.url, 'http://dashboard.invalid');
        } catch {
            return send(res, 400, { error: 'Bad request', code: 'url.invalid' });
        }
        const pathname = url.pathname;

        // Probes for load balancers, Docker and Prometheus. No secrets here.
        if (pathname === '/healthz') return send(res, 200, { status: 'ok' });
        if (pathname === '/readyz') {
            const ready = deps.isReady ? deps.isReady() : true;
            return send(res, ready ? 200 : 503, { status: ready ? 'ready' : 'starting' });
        }
        if (pathname === '/metrics') {
            if (!metricsAllowed(req)) return send(res, 401, { error: t('errors.unauthorized'), code: 'auth.required' });
            res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8', 'Cache-Control': 'no-store' });
            return res.end(metrics.prometheus() + (deps.threatScore ? deps.threatScore.prometheus() : '') + (deps.microcache ? deps.microcache.prometheus() : '') + (deps.atr ? deps.atr.prometheus() : '') + workspaceMetrics());
        }

        if (!pathname.startsWith('/api/')) {
            const entry = STATIC_FILES[pathname];
            if (entry && (req.method === 'GET' || req.method === 'HEAD')) return serveStatic(req, res, entry);
            res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
            return res.end('not found');
        }

        const ip = clientIp(req);
        const session = sessionOf(req);
        const key = `${req.method} ${pathname}`;
        // While multi-user mode is off its API does not exist.
        if (isMultiUserPath(pathname) && !multiUserOn()) return send(res, 404, { error: t('errors.notFound'), code: 'notFound' });
        const found = resolve(req.method, pathname);
        let rt = null;

        try {
            if (req.method !== 'GET' && req.method !== 'HEAD' && !originAllowed(req)) {
                throw new HttpError(403, 'origin', t('errors.forbidden'));
            }

            const config = cfg();
            if (config.maintenanceMode && !lists.isWhitelisted(ip) && !session && key !== 'POST /api/login' && key !== 'GET /api/session') {
                throw new HttpError(503, 'maintenance', t('errors.maintenance'));
            }
            if (!found) {
                const known = pathKnown(pathname);
                throw new HttpError(known ? 405 : 404, known ? 'method' : 'notFound', t('errors.notFound'));
            }
            const { entry, scoped } = found;

            // The workspace this request works on: the one named in the path,
            // or the default one (the platform owner's) on the legacy paths.
            const workspaceId = scoped ? found.workspaceId : entry.level === 'workspace' || entry.level === 'platform' ? DEFAULT_WORKSPACE : null;
            const exists = !scoped || (isWorkspaceId(workspaceId) && Boolean(registry && registry.getWorkspace(workspaceId)));
            if (scoped && exists && workspaceId !== DEFAULT_WORKSPACE) rt = deps.workspaces.get(workspaceId);

            // A Bearer token is checked against the token store of the
            // addressed workspace only, so a token of one workspace is not a
            // token anywhere else. Used only when there is no session.
            const tokenStore = scoped && workspaceId !== DEFAULT_WORKSPACE ? (rt ? rt.tokens : null) : deps.tokens;
            const token = session || !tokenStore ? null : tokenStore.verify(req.headers.authorization);

            let role = null;
            if (entry.level !== 'public') {
                const personal = entry.level === 'account' || entry.role === 'account';
                if (token) {
                    // Tokens send no cookies, so CSRF does not apply; scope and role do.
                    if (personal || entry.level === 'manage' || entry.scope === null || !tokenStore.allows(token, entry.scope)) throw new HttpError(403, 'tokens.scope', t('errors.tokens_scope'));
                    role = workspaceId === DEFAULT_WORKSPACE ? 'platform' : ['viewer', 'editor', 'owner'].includes(token.role) ? token.role : 'viewer';
                } else {
                    if (!session) throw new HttpError(401, 'auth.required', t('errors.unauthorized'));
                    if (req.method !== 'GET' && !auth.checkCsrf(req, session)) {
                        throw new HttpError(403, 'csrf', t('errors.csrf'));
                    }
                    if (session.mustChangePassword && !PASSWORD_CHANGE_ROUTES.has(key)) throw new HttpError(403, 'auth.passwordChangeRequired', t('errors.password_changeRequired'));
                    role = personal ? 'account' : session.userId === OWNER_USER ? 'platform' : workspaceId && exists ? registry.roleOf(session.userId, workspaceId) : null;
                }
                if (!personal) {
                    // A workspace that does not exist and one the caller is not a
                    // member of answer the same way.
                    if (scoped && (!exists || !role || (workspaceId !== DEFAULT_WORKSPACE && !rt))) throw new HttpError(404, 'workspace.notFound', t('errors.workspace_notFound'));
                    // The legacy paths are the platform owner's (default workspace and platform).
                    if (!roleAtLeast(role, entry.role || 'platform')) throw new HttpError(403, 'forbidden', t('errors.forbidden'));
                    // The default workspace's global stores and platform channels are not its extra members' (routes.js).
                    if (workspaceId === DEFAULT_WORKSPACE && role !== 'platform' && DEFAULT_MEMBER_DENIED.has(entry.key)) throw new HttpError(403, 'forbidden', t('errors.forbidden'));
                    // A suspended workspace is read-only for its members.
                    if (rt && rt.suspended() && role !== 'platform' && req.method !== 'GET') throw new HttpError(403, 'workspace.suspended', t('errors.workspace_suspended'));
                }
            }

            const handler =
                entry.level === 'public' ? publicRoutes[entry.key] : entry.level === 'account' ? routes[entry.key] : entry.level === 'manage' ? management[entry.key] : handlersFor(workspaceId, rt)[entry.key];
            if (!handler) throw new HttpError(404, 'notFound', t('errors.notFound'));

            const isOwnerSession = Boolean(session) && session.userId === OWNER_USER;
            const ctx = {
                req,
                res,
                url,
                ip,
                session,
                token,
                role,
                workspaceId,
                rt,
                // Where traffic goes is the platform owner's call, unless the
                // hidden workspaces.usersMayEditUpstreams flag is on.
                canEditUpstreams: role === 'platform' ? 'platform' : Boolean(cfg().workspaces && cfg().workspaces.usersMayEditUpstreams === true && roleAtLeast(role, 'editor')),
                // Long-lived streams ask again before every push.
                recheck() {
                    if (token) return Boolean(tokenStore.verify(req.headers.authorization));
                    const s = sessionOf(req);
                    if (!s) return false;
                    if (s.userId === OWNER_USER) return true;
                    // The default workspace has no runtime of its own (its stores are the platform's).
                    return Boolean(workspaceId) && roleAtLeast(registry.roleOf(s.userId, workspaceId), entry.role || 'platform') && (workspaceId === DEFAULT_WORKSPACE || Boolean(deps.workspaces.get(workspaceId)));
                },
            };
            // Decision 1: every time the platform owner opens another
            // workspace it is written down where that workspace's owner sees it.
            if (rt && isOwnerSession && entry.key !== 'GET /api/v1/workspaces/{id}/admin-access') recordAdminAccess(rt, ip, entry, url);

            const result = await handler(ctx);
            if (entry.audit) {
                const detail = auditDetail(entry.key, req.parsedBody, result) || {};
                const who = token ? { token: token.id } : session && session.userId !== OWNER_USER ? { user: registry.getUser(session.userId).username } : {};
                // A workspace's own changes go to its audit log; everything else
                // to the platform's, with the workspace it was about.
                const own = rt && entry.level === 'workspace';
                const full = { ...detail, ...who, ...(!own && scoped ? { workspace: workspaceId } : {}) };
                (own ? rt.audit : deps.audit).record(entry.audit, ip, Object.keys(full).length ? full : null);
                if (own && rt.onEvent) rt.onEvent(entry.audit, { ip, ...detail });
                else if (!own && deps.onEvent) deps.onEvent(entry.audit, { ip, ...detail });
            }
            if (!res.headersSent) send(res, 200, result);
        } catch (err) {
            if (key === 'POST /api/login' && deps.audit && err.code !== 'auth.locked') deps.audit.recordFailure(ip, err.code || 'error');
            if (!res.headersSent) fail(res, err);
        }
    }

    const server = http.createServer((req, res) => {
        handle(req, res).catch((err) => fail(res, err));
    });
    server.requestTimeout = 30000;
    server.headersTimeout = 20000;
    server.maxHeadersCount = 100;
    return server;
}

module.exports = { createDashboardServer, HttpError, CSP };
