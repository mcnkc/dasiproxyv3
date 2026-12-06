'use strict';

// dasiiproxy application factory.
// createApp() builds the proxy server and the dashboard server without
// listening, so tests can start isolated instances on random ports.

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { createLogger } = require('./logging/logger');
const { createAccessLog } = require('./logging/access-log');
const { createMetrics } = require('./stats/metrics');
const { countryOf, createCountryDelta } = require('./stats/countries');
const { createDecisionLog } = require('./stats/decisions');
const { createVerifier } = require('./security/bots');
const { createHealth } = require('./proxy/health');
const { createBalancer } = require('./proxy/balancer');
const { createMicrocache } = require('./proxy/cache');
const { createAtr } = require('./proxy/atr');
const { createTlsManager } = require('./tls/manager');
const { createBanSync } = require('./integrations/cfbans');
const { createTokenStore } = require('./admin/tokens');
const { createWebhooks } = require('./integrations/webhooks');
const { createPluginHost } = require('./plugins/loader');
const { createStatusPage } = require('./status/page');
const { createStorage } = require('./storage');
const { createNotifier } = require('./integrations/notifier');
const { createExpiryAlerts } = require('./tls/expiry');
const { createCloudflareClient } = require('./integrations/cloudflare');
const { createRuleStore } = require('./rules/store');
const { createThreatScore } = require('./security/score');
const { createAttackMode } = require('./security/attack');
const { monitorEventLoopDelay } = require('perf_hooks');
const { createRuleEngine } = require('./rules/engine');
const { normalizeHost } = require('./config/vhosts');
const { createIpResolver, canonicalIp, buildBlockList, contains } = require('./security/ip');
const { createBanStore } = require('./security/bans');
const { createRateLimiter } = require('./security/ratelimit');
const { createVhostStore } = require('./config/vhosts');
const { createSettings } = require('./config/settings');
const { createPipeline } = require('./proxy/pipeline');
const { createForwarder } = require('./proxy/forward');
const { createDebouncedWriter, writeFileAtomic, writeFileAtomicSync } = require('./util/atomic-write');
const { createDpSessionApi, generateApiKey } = require('./sessions/api');
const { createAuth } = require('./admin/auth');
const { createAuditLog } = require('./admin/audit');
const { createDashboardServer } = require('./admin/server');
const { hashPasswordSync, verifyPassword } = require('./admin/password');
const { createRepository } = require('./workspaces/repository');
const { createRegistry } = require('./workspaces/registry');
const { createAccounts } = require('./workspaces/accounts');
const { createWorkspaces } = require('./workspaces/runtime');
const { ensurePlatformSecret } = require('./workspaces/migrate');
const { createUpdater } = require('./update/manager');
const { t, loadLocale } = require('./i18n');
const { version } = require('../package.json');

const ROOT_DIR = path.join(__dirname, '..');
const MAX_DP_SESSIONS = 50000;
const CHEAP_REJECT = new Set(['blacklist', 'origin.notCloudflare', 'host.invalid', 'honeypot']);
const ERROR_PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const ERROR_CODES = [400, 401, 403, 404, 405, 413, 414, 429, 500, 502, 503, 504, 505];
const MAX_FINGERPRINT_PART = 512;

function readJson(file, fallback) {
    try {
        if (!fs.existsSync(file)) return { value: fallback };
        return { value: JSON.parse(fs.readFileSync(file, 'utf8')) };
    } catch (e) {
        return { error: e, value: fallback };
    }
}

function createApp(options = {}) {
    const dataDir = options.dataDir || ROOT_DIR;
    const assetsDir = options.assetsDir || ROOT_DIR;
    const log = options.logger || createLogger({ silent: Boolean(options.silent) });
    const timers = [];
    const watchers = [];
    const writers = [];
    let dashboardPort = 8081;
    // Cluster role (src/cluster/supervisor.js): null for a single process,
    // else { role: 'leader' | 'follower', slot, send(msg), onMessage(fn) }.
    // The leader serves the dashboard and owns every data file; followers
    // only proxy, send bans and samples to the leader, and reload the files
    // the leader writes.
    const clusterRole = options.cluster || null;
    const follower = Boolean(clusterRole && clusterRole.role === 'follower');
    // Outbound webhooks (leader / single process only). Set up below once
    // settings exist; events before that are dropped.
    let webhooks = null;
    let pluginHost = null;
    const emitEvent = (event, data) => {
        if (webhooks) webhooks.emit(event, data);
        if (pluginHost) pluginHost.emit(event, data);
    };
    const NO_WRITER = { schedule() {}, flush: () => Promise.resolve() };

    const settings = createSettings({ dataDir, env: options.env || process.env, log, hashLegacyPassword: hashPasswordSync });
    settings.load();
    const cfg = () => settings.get();
    if (!follower) webhooks = createWebhooks({ getConfig: cfg, log, ...(options.webhookSend ? { send: options.webhookSend } : {}) });
    // Trusted plugins (off by default); every worker loads them.
    pluginHost = createPluginHost({ dataDir, getConfig: cfg, getPublicConfig: () => settings.publicView(), log });
    pluginHost.load();

    // ---- Workspaces (multi-user mode; see docs/workspaces.md) ----
    // The model always exists: without workspaces.json there is the
    // 'default' workspace and the platform owner. Followers only read it.
    const repo = createRepository({ dataDir });
    const registry = createRegistry({ dataDir, log, readOnly: follower });
    registry.load();
    const accounts = createAccounts({ registry, getConfig: cfg, verifyPassword, hashPasswordSync });

    const ipResolver = createIpResolver({ getSettings: cfg, dataDir, log, fetcher: options.fetcher });
    // Version updates from the dashboard (leader / single process only; the
    // install itself is done by the update agent, see src/update/manager.js).
    const updater = follower ? null : createUpdater({ dataDir, version, env: options.env || process.env, log, fetchImpl: options.updateFetch });

    // ---- TLS (HTTPS listener, certificates, ACME) ----
    const tlsManager = createTlsManager({
        dataDir,
        getConfig: cfg,
        log,
        // ACME challenge answers must reach every worker.
        broadcast: (msg) => clusterRole && !follower && clusterRole.send(msg),
        fetchImpl: options.acmeFetch,
        acmePollMs: options.acmePollMs,
    });
    let httpsServer = null;


    const logsDir = path.join(dataDir, 'logs');
    if (!fs.existsSync(logsDir)) fs.mkdirSync(logsDir);

    const accessLog = createAccessLog({ dir: logsDir, log, getRetentionDays: () => cfg().accessLogRetentionDays });
    writers.push(accessLog);
    function logRequest(ip, method, host, url, sessionId) {
        accessLog.write(`[SESSION: ${sessionId}] IP: ${ip} | METHOD: ${method} | URL: ${host}${url}`);
    }

    // Error pages are loaded once and pre-split at their placeholders
    // ({{requestId}}, {{host}}, {{time}}) into ready Buffers (P12), so a
    // rejection costs a Buffer.concat, not a regex over a 40 KB page.
    const staticPagesCache = {};
    for (const code of ERROR_CODES) {
        try {
            const html = fs.readFileSync(path.join(assetsDir, 'staticPages', `${code}.html`), 'utf8');
            staticPagesCache[code] = html.split(/\{\{(requestId|host|time)\}\}/).map((part, i) => (i % 2 ? part : Buffer.from(part)));
        } catch {
            staticPagesCache[code] = null;
        }
    }
    const escapeHtml = (v) => String(v).replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';');
    function renderErrorPage(code, ctx) {
        const parts = staticPagesCache[code];
        if (!parts) return code + ' ' + (http.STATUS_CODES[code] || '') + '\nRequest ID: ' + ctx.requestId + '\n';
        const vars = { requestId: ctx.requestId, host: ctx.host || '', time: new Date().toISOString() };
        return Buffer.concat(parts.map((p) => (typeof p === 'string' ? Buffer.from(escapeHtml(vars[p])) : p)));
    }

    // Upstream error responses are replaced with dasiiproxy pages only when
    // that is the route's mode and the body is HTML or empty, so JSON API
    // errors pass through untouched (B2).
    function shouldReplace(status, headers, route) {
        if (status < 400 || !ERROR_CODES.includes(status)) return false;
        const mode = route.options.errorPages || (cfg().preferDefaultStaticPages === false ? 'passthrough' : 'replace');
        if (mode !== 'replace') return false;
        // JSON/XML API errors pass through; pages and plain-text stack traces do not.
        const type = String(headers['content-type'] || '').toLowerCase();
        return type === '' || type.startsWith('text/') || headers['content-length'] === '0';
    }

    // Generic error body; never includes internal details such as ports.
    function sendError(res, status, ctx, extraHeaders = {}) {
        if (res.headersSent) return res.destroy();
        const headers = { 'Cache-Control': 'no-store', 'X-Request-Id': ctx.requestId, ...extraHeaders };
        if (status === 429) headers['Retry-After'] = '60';
        if (status === 503 && !headers['Retry-After']) headers['Retry-After'] = '300';
        // A workspace's own page for this status, when it has one.
        const custom = ctx.ws ? ctx.ws.errorPage(status) : null;
        if (custom) {
            const vars = { requestId: ctx.requestId, host: ctx.host || '', time: new Date().toISOString() };
            res.writeHead(status, { ...headers, 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': ERROR_PAGE_CSP });
            return res.end(Buffer.concat(custom.map((p) => (typeof p === 'string' ? Buffer.from(escapeHtml(vars[p])) : p))));
        }
        if (cfg().preferDefaultStaticPages === false || !staticPagesCache[status]) {
            res.writeHead(status, { ...headers, 'Content-Type': 'text/plain; charset=utf-8' });
            return res.end(status + ' ' + http.STATUS_CODES[status] + '\nRequest ID: ' + ctx.requestId + '\n');
        }
        // Error pages are self-contained: inline CSS, no scripts, no requests.
        res.writeHead(status, { ...headers, 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': ERROR_PAGE_CSP });
        res.end(renderErrorPage(status, ctx));
    }

    // Followers stay silent: health and attack events are also seen by the
    // leader, so one alert goes out per cluster.
    const notifier = follower ? { notify() {}, tick() {}, isQuiet: () => false, test: () => ({ ok: false, code: 'notify.notConfigured' }), status: () => null } : createNotifier({ getConfig: cfg, log, timeZone: () => cfg().timezone, ...(options.notifierPost ? { post: options.notifierPost } : {}) });
    // Certificate expiry alerts (manual and ACME certificates); only the
    // leader checks, so one alert goes out per cluster. A certificate whose
    // names all belong to one workspace (the rule workspace owners import
    // by) alerts that workspace's channels; others the platform's. A
    // warning is not handed over during quiet hours: it is sent, with its
    // details, at the first check after them.
    function certNotifier(cert) {
        const names = Array.isArray(cert.names) ? cert.names.map((n) => String(n).toLowerCase()) : [];
        if (names.length && workspaces) {
            for (const rt of workspaces.list()) if (names.every((n) => rt.vhosts.get(n))) return rt.notifier;
        }
        return notifier;
    }
    const certAlerts = follower
        ? null
        : createExpiryAlerts({
              file: path.join(dataDir, 'cert-alerts.json'),
              listCerts: () => tlsManager.store.list(),
              notify: (event, domain, detail, cert) => {
                  const n = certNotifier(cert || {});
                  if (event === 'certs.expiring' && n.isQuiet && n.isQuiet()) return false;
                  return n.notify(event, domain, detail);
              },
              getDays: () => tlsManager.httpsSettings().expiryAlertDays,
              log,
          });
    function checkCertExpiry() {
        try {
            certAlerts.check();
        } catch (e) {
            log.error('[TLS] expiry check failed:', e.message);
        }
    }
    {
        const timer = setInterval(() => {
            notifier.tick();
            workspaces.tick();
        }, 60000);
        timer.unref();
        timers.push(timer);
    }

    const balancer = createBalancer();
    // Capacity-aware admission (off by default); loopDelay is the attack
    // sampler's event-loop histogram of the current window.
    const atr = createAtr({ getSettings: cfg, getLoopDelayMs: () => loopDelay.percentile(99) / 1e6 });
    const microcache = createMicrocache({ maxEntries: cfg().microcacheMaxEntries || 10000, maxBytes: (cfg().microcacheMaxMB || 64) * 1024 * 1024 });

    // Answer from a cache entry.
    function sendCached(req, res, ctx, entry, label) {
        const headers = stripForCache(entry.headers);
        for (const [k, v] of Object.entries(ctx.responseHeaders || {})) if (!headers.has(k.toLowerCase())) headers.set(k.toLowerCase(), v);
        // Rule response headers apply to cached answers exactly as to forwarded ones.
        if (ctx.ruleResponseHeaders) for (const [k, v] of ctx.ruleResponseHeaders) headers.set(k, v);
        if (ctx.cacheHeader) headers.set('x-dasii-cache', label);
        headers.set('age', String(Math.max(0, Math.floor((Date.now() - entry.storedAt) / 1000))));
        headers.set('content-length', String(entry.body.length));
        const raw = [];
        for (const [k, v] of headers) for (const x of [].concat(v)) raw.push(k, String(x));
        res.writeHead(entry.status, raw);
        res.end(req.method === 'HEAD' ? undefined : entry.body);
    }
    const CACHE_DROP = new Set(['connection', 'keep-alive', 'transfer-encoding', 'content-length', 'age', 'x-dasii-cache', 'set-cookie', 'upgrade', 'te', 'trailer', 'proxy-connection']);
    function stripForCache(h) {
        const m = new Map();
        for (const [k, v] of Object.entries(h)) if (!CACHE_DROP.has(k) && !['__proto__', 'constructor', 'prototype'].includes(k)) m.set(k, v);
        return m;
    }
    // Compression settings for a request, or null: only for clients that did
    // not come through Cloudflare (it compresses), never under attack or
    // when the event loop is busy.
    function compressionFor(route, ctx) {
        const c = cfg().compression;
        if (!c || c.enabled !== true || route.options.compress === false) return null;
        if (ctx.client && ctx.client.viaCloudflare) return null;
        // loopDelay: the attack sampler's histogram of the current window (cheap).
        if (attack.active() || loopDelay.percentile(99) / 1e6 > (c.maxEventLoopDelayMs || 100)) return null;
        return { minBytes: c.minBytes || 1024, gzipLevel: c.gzipLevel || 6, brotliQuality: c.brotliQuality || 4 };
    }
    const forwarder = createForwarder({
        balancer,
        log,
        shouldReplace,
        errorResponse: (res, status, ctx) => sendError(res, status, ctx),
        onUpstreamError(err, ctx, status) {
            metrics.upstreamError();
            ctx.upstreamFailed = true;
            log.error('[UPSTREAM ERROR]', ctx.host, status, err.code || err.message, ctx.requestId);
            health.markFailure(ctx.routeHost || ctx.matchHost || ctx.host, err.code);
        },
    });

    // ---- Blacklist (IPs and CIDR ranges, optional expiry) ----
    const blacklistPath = path.join(dataDir, 'blacklist.json');
    const banStore = createBanStore({ file: blacklistPath, log, readOnly: follower });
    // A follower applies a ban at once and asks the leader to store it.
    // Until the leader's file shows it, the ban is re-applied after every
    // reload of blacklist.json (kept for 60 s).
    const pendingBans = new Map(); // target -> { opts, at }
    function storeBan(target, opts) {
        const entry = banStore.ban(target, opts);
        if (!follower && entry) emitEvent('ban.created', { target, source: opts.source || 'manual', reason: opts.reason || '' });
        if (follower && entry) {
            pendingBans.set(target, { opts, at: Date.now() });
            clusterRole.send({ type: 'ban', target, opts });
        }
        return entry;
    }
    function reloadBans() {
        const parsed = banStore.load() === true;
        if (!follower) return;
        const t = Date.now();
        for (const [target, p] of pendingBans) {
            // Confirmed only when the leader's file was read and holds the ban
            // with at least the same expiry; a later disappearance is an unban.
            const e = parsed ? banStore.get(target) : null;
            const until = Number.isFinite(p.opts.durationMs) ? p.at + p.opts.durationMs : null;
            const covered = e && (e.expiresAt === null || (until !== null && e.expiresAt >= until - 1000));
            if (t - p.at > 60000 || covered) pendingBans.delete(target);
            if (!covered && t - p.at <= 60000) banStore.ban(target, { ...p.opts, durationMs: Number.isFinite(p.opts.durationMs) ? Math.max(1000, p.opts.durationMs - (t - p.at)) : p.opts.durationMs });
        }
    }
    banStore.load();
    writers.push(banStore);

    // Whitelist entries may be IPs or CIDR ranges. settings.get() returns a
    // new array after every reload, so the list is rebuilt only then.
    let whitelistSource = null;
    let whitelistList = null;
    function whitelist() {
        const entries = cfg().ipWhitelist;
        if (entries !== whitelistSource) {
            whitelistSource = entries;
            whitelistList = buildBlockList(entries).list;
        }
        return whitelistList;
    }

    const lists = {
        isWhitelisted: (ip) => contains(whitelist(), ip),
        isBlacklisted: (ip) => banStore.isBanned(ip),
        blacklistArray: () => banStore.list().map((e) => e.target),
        blacklistEntries: () => banStore.list(),
        // true when a new or longer ban was stored. banStore.ban never shortens
        // a ban; a range covering the IP does not stop an exact entry.
        ban(ip, opts) {
            const before = banStore.get(ip);
            const entry = storeBan(ip, opts);
            return Boolean(entry) && entry !== before;
        },
        unban(ip) {
            const removed = banStore.remove(ip);
            // The supervisor forgets the ban and every follower drops it.
            if (removed && clusterRole && !follower) clusterRole.send({ type: 'unban', target: ip });
            return removed;
        },
        // Bulk import and export (src/security/ban-transfer.js). The import is
        // one save of blacklist.json, which followers reload; no ban.created
        // per entry (the audit event ban.imported stands for the batch).
        ownBans: () => banStore.list(),
        importBans(entries, opts) {
            const r = banStore.importEntries(entries, opts);
            if (clusterRole && !follower) for (const target of r.removed) clusterRole.send({ type: 'unban', target });
            return r;
        },
    };

    const limiter = createRateLimiter({
        getSettings: () => effectiveConfig(),
        onBan(ip, key, durationMs, strike) {
            // Ban the whole IPv6 /64, since the limiter counts it as one client.
            const target = key.includes('/') ? key : ip;
            storeBan(target, { reason: `rate limit (strike ${strike})`, source: 'rateLimit', durationMs });
            log.warn('[AUTO BAN]', target, `${Math.round(durationMs / 60000)} min`);
        },
    });
    timers.push(
        setInterval(() => {
            limiter.sweep();
            banStore.sweep();
            globalLimiter.sweep();
            workspaces.sweep();
        }, 30000)
    );

    const rateLimiter = {
        isLimited: (ip) => limiter.hit(ip).limited,
    };

    // ---- Vhosts ----
    const vhostsPath = path.join(dataDir, 'vhosts.json');
    const vhosts = createVhostStore({ file: vhostsPath, log });
    vhosts.load();

    // ---- Workspaces besides the default one (multi-user mode) ----
    // Each has its own stores (src/workspaces/runtime.js). They are served
    // whether the mode is on or off: the switch only gates logins and the
    // management API. Runtimes are made by workspaces.sync(), further down,
    // once the things they share (storage, bot verifier, scores) exist.
    const workerCount = clusterRole ? Math.max(1, Number((options.env || process.env).DASIIPROXY_WORKERS) || cfg().workers || 1) : 1;
    // One high per-client limit above the per-workspace limits; it never bans.
    const globalLimiter = createRateLimiter({ getSettings: () => ({ rateLimit: (cfg().multiUser || {}).globalRateLimit, rateLimitBanMultiplier: 0 }) });
    const workspaces = createWorkspaces({
        repo,
        registry,
        log,
        follower,
        defaultVhosts: vhosts,
        workerCount,
        getPlatformConfig: cfg,
        getPlatformSecret() {
            if (!cfg().platformSecret && !follower) ensurePlatformSecret(settings);
            return cfg().platformSecret;
        },
        getStorage: () => storage,
        getRuleDeps: () => ({
            botVerifier,
            getScore: (ip) => threatScore.get(ip),
            validateOptions: () => ({ messageKeys: Object.keys(loadLocale('tr').proxy.ruleMessages || {}) }),
        }),
        hooks: {
            cloudflareBaseUrl: options.cloudflareBaseUrl,
            notifierOptions: options.notifierPost ? { post: options.notifierPost } : undefined,
            rateFactor() {
                const e = attack.effects();
                return e && Number.isFinite(e.rateLimitFactor) && e.rateLimitFactor > 0 && e.rateLimitFactor < 1 ? e.rateLimitFactor : null;
            },
            onBan(rt, target, opts) {
                log.warn('[AUTO BAN]', target, `${Math.round((opts.durationMs || 0) / 60000)} min`, rt.id);
                if (follower) clusterRole.send({ type: 'ban', workspace: rt.id, target, opts });
            },
            onRuleLog: (rt, id, ctx) => logBlock({ reason: `rule.log:${id}` }, ctx),
            onNewSession: () => attackWindow.newSessions++,
            webhookSend: options.webhookSend,
            attackActive: () => attack.active(),
            routeState: (domain, r) => (health.isDown(domain) || balancer.routeDown(r) ? 'down' : health.statusOf(domain) === 'up' ? 'up' : 'unknown'),
        },
    });

    // Active + passive upstream health; alerts on down/up transitions.
    const health = createHealth({
        // Every workspace's routes are health-checked.
        vhosts: workspaces.allRoutes,
        intervalMs: options.healthIntervalMs || 30000,
        onUpstream: (u, ok) => balancer.setActive(u, ok),
        onChange(host, status) {
            log.warn('[HEALTH]', host, status);
            // The alert goes to the channels of the workspace that owns the host.
            const owner = workspaces.byHost(host);
            (owner ? owner.notifier : notifier).notify(status === 'down' ? 'upstream.down' : 'upstream.up', host, status === 'down' ? t('notify.upstreamDown') : null);
        },
    });

    // Watches the data directory, not single files: atomic saves replace the
    // file (rename), and a watch on the old file would stop firing.
    // hotDomainDetect is read per event so it can be switched at runtime.
    function startWatchers() {
        const reloaders = {
            [path.basename(vhostsPath)]: () => reloadVhosts(),
            [path.basename(blacklistPath)]: () => reloadBans(),
            'rules.json': () => ruleStore.load(),
            'workspaces.json': () => reloadWorkspaces(),
            'users.json': () => reloadWorkspaces(),
            'attack-control.json': () => follower || readAttackControl(),
            [path.basename(settings.paths.configPath)]: () => {
                try {
                    settings.load();
                    log.info('[CONFIG] config.json reloaded');
                } catch (e) {
                    log.error('[CONFIG ERROR]', e.message);
                }
            },
        };
        const pending = new Map();
        const dirs = new Set([dataDir, path.dirname(settings.paths.configPath)]);
        for (const dir of dirs) {
            try {
                const w = fs.watch(dir, (eventType, filename) => {
                    const fn = filename && reloaders[String(filename)];
                    // Followers always follow the leader's files.
                    if (!fn || (!cfg().hotDomainDetect && !follower)) return;
                    clearTimeout(pending.get(fn));
                    pending.set(fn, setTimeout(fn, 150));
                });
                w.on('error', (e) => log.error('[WATCH ERROR]', dir, e.message));
                watchers.push({ close: () => { w.close(); for (const t of pending.values()) clearTimeout(t); } });
            } catch (e) {
                log.error('[WATCH ERROR]', dir, e.message);
            }
        }
        // Workspace directories: changes made by hand, by the CLI or (for a
        // follower) by the leader.
        let wsTimer = null;
        const w = workspaces.watch(() => {
            if (!cfg().hotDomainDetect && !follower) return;
            clearTimeout(wsTimer);
            wsTimer = setTimeout(() => {
                workspaces.reloadFiles();
                reloadVhosts();
            }, 200);
        });
        if (w) watchers.push({ close: () => { w.close(); clearTimeout(wsTimer); } });
    }
    function reloadWorkspaces() {
        registry.load();
        const { removed } = workspaces.sync();
        for (const id of removed) microcache.forgetOwner(id);
    }

    // ---- dpsession: fingerprint -> session UUID ----
    // Sessions and statistics go through the storage adapter (json or sqlite).
    const storage = createStorage({ dataDir, kind: cfg().storage, log });
    let dpSessions = new Map();
    {
        const { value, error } = storage.read('dpsessions');
        if (error) log.error('[dpSession ERROR] dpsessions.json could not be read:', error.message);
        else dpSessions = new Map(Object.entries(value || {}));
        log.info('[dpSession] loaded', dpSessions.size, 'session(s)');
    }
    const sessionsWriter = follower ? NO_WRITER : storage.writer('dpsessions', () => JSON.stringify(Object.fromEntries(dpSessions)), {
        delayMs: 2000,
        onError: (e) => log.error('[dpSession ERROR] save failed:', e.message),
    });
    writers.push(sessionsWriter);
    // First-seen times for the rule field session.age (memory only; sessions
    // loaded from disk count from process start).
    const dpFirstSeen = new Map();
    const startedAt = Date.now();
    function getSessionAge(ip, req) {
        const ua = String(req.headers['user-agent'] || 'unknown').slice(0, MAX_FINGERPRINT_PART);
        const fingerprint = `${ip}|${ua}|${String(req.headers['accept-language'] || 'unknown').slice(0, 128)}`;
        const seen = dpFirstSeen.get(fingerprint);
        if (seen) return Math.floor((Date.now() - seen) / 1000);
        return dpSessions.has(fingerprint) ? Math.floor((Date.now() - startedAt) / 1000) : 0;
    }
    function getDpSession(ip, req) {
        const ua = String(req.headers['user-agent'] || 'unknown').slice(0, MAX_FINGERPRINT_PART);
        const acceptLang = String(req.headers['accept-language'] || 'unknown').slice(0, 128);
        const fingerprint = `${ip}|${ua}|${acceptLang}`;
        const existing = dpSessions.get(fingerprint);
        if (existing) return existing;
        dpFirstSeen.set(fingerprint, Date.now());
        attackWindow.newSessions++;
        if (dpFirstSeen.size > MAX_DP_SESSIONS) dpFirstSeen.delete(dpFirstSeen.keys().next().value);
        if (dpSessions.size >= MAX_DP_SESSIONS) {
            // Drop the oldest 10% (Map keeps insertion order), not everything.
            let n = MAX_DP_SESSIONS / 10;
            for (const k of dpSessions.keys()) {
                dpSessions.delete(k);
                if (--n <= 0) break;
            }
        }
        const sessionId = crypto.randomUUID();
        dpSessions.set(fingerprint, sessionId);
        sessionsWriter.schedule();
        return sessionId;
    }
    const sessionsView = {
        size: () => dpSessions.size,
        entries: () => dpSessions.entries(),
        toObject: () => Object.fromEntries(dpSessions),
    };

    // ---- Metrics (live, rolling window, history) ----
    const metrics = createMetrics({ isKnownHost: (h) => Boolean(vhosts.get(h)) });
    // The default workspace's own traffic (requests to its routes), for its
    // extra members in multi-user mode: the platform numbers above also count
    // every other workspace. Kept in the same stats document.
    const defaultMetrics = createMetrics({ isKnownHost: (h) => Boolean(vhosts.get(h)) });
    const ownedByDefault = (ctx) => Boolean(ctx && !ctx.ws && ctx.host && vhosts.get(ctx.matchHost || ctx.host));
    {
        const stored = storage.read('stats').value || null;
        metrics.restore(stored);
        defaultMetrics.restore(stored && stored.default);
    }
    // Visitor countries: a follower hands its counts to the leader with each
    // snapshot, per scope: 'platform', 'default' or 'ws:<workspace id>'
    // (its own metrics are never shown, so it does not count there). Unlike
    // the traffic chart (the leader's own requests, docs/workers.md) the
    // country card covers every worker.
    const countryDeltas = follower ? new Map() : null;
    function countCountry(m, scope, code, blocked) {
        if (!countryDeltas) return m.countryHit(code, blocked);
        let d = countryDeltas.get(scope);
        if (!d) countryDeltas.set(scope, (d = createCountryDelta()));
        d.hit(code, blocked);
    }
    const metricsWriter = follower ? NO_WRITER : storage.writer('stats', () => JSON.stringify({ ...metrics.toJSON(), default: defaultMetrics.toJSON() }), {
        delayMs: 1000,
        onError: (e) => log.error('[STATS] save failed:', e.message),
    });
    writers.push(metricsWriter);
    timers.push(
        setInterval(() => {
            metricsWriter.schedule();
            workspaces.saveStats();
        }, 5 * 60 * 1000)
    );

    const dpSessionApi = createDpSessionApi({
        getConfig: cfg,
        log,
        findIpsForSession(sid) {
            const ips = new Set();
            for (const [fingerprint, id] of dpSessions) if (id === sid) ips.add(fingerprint.split('|')[0]);
            return Array.from(ips);
        },
        ban: (ips) => ips.filter((ip) => lists.ban(ip, { source: 'dpsession', reason: 'dpsession API' })),
        unban: (ips) => ips.filter((ip) => lists.unban(ip)),
    });

    // Block log aggregation (P4): during an attack every blocked request
    // would print a line. The first block per reason in a 10 s window is
    // logged in full, the rest only counted and summarised. Details stay
    // available per request in the decision log.
    const blockWindow = new Map(); // reason -> count after the first
    function logBlock(decision, ctx) {
        const n = blockWindow.get(decision.reason);
        if (n === undefined) {
            blockWindow.set(decision.reason, 0);
            log.warn('[BLOCK]', decision.reason, decision.rule || '', ctx.ip, ctx.host || '-');
        } else blockWindow.set(decision.reason, n + 1);
    }
    timers.push(
        setInterval(() => {
            for (const [reason, n] of blockWindow) if (n > 0) log.warn('[BLOCK]', reason, `x${n} more in 10 s`);
            blockWindow.clear();
        }, 10000)
    );

    // ---- Proxy server ----
    const decisions = createDecisionLog();
    const botVerifier = options.botVerifier || createVerifier();
    // ---- Attack mode (Saldiri Modu) ----
    // While active, the settings below are seen through effectiveConfig():
    // stricter per-client limit, stricter bot policy, lower score thresholds.
    // The derived object is cached so compiled rule sets are reused.
    const attack = createAttackMode({ getSettings: cfg, onTransition: (from, to, info) => onAttackTransition(from, to, info) });
    let memoBase = null;
    let memoEffects = null;
    let memoOut = null;
    function effectiveConfig() {
        const c = cfg();
        const e = attack.effects();
        if (!e) return c;
        if (c === memoBase && e === memoEffects) return memoOut;
        const out = { ...c };
        if (Number.isFinite(e.rateLimitFactor) && e.rateLimitFactor > 0 && e.rateLimitFactor < 1 && c.rateLimit) {
            out.rateLimit = { ...c.rateLimit, limit: Math.max(1, Math.floor(c.rateLimit.limit * e.rateLimitFactor)) };
        }
        if (e.strictBots) out.botPolicy = { ...(c.botPolicy || {}), 'ai-training': 'block', 'ai-search': 'block', 'seo-tools': 'block' };
        if (Number.isFinite(e.scoreThresholdFactor) && e.scoreThresholdFactor > 0 && e.scoreThresholdFactor < 1 && c.threatScore && c.threatScore.policy) {
            const p = c.threatScore.policy;
            const f = (v) => (Number.isFinite(v) ? Math.max(1, Math.floor(v * e.scoreThresholdFactor)) : v);
            out.threatScore = { ...c.threatScore, policy: { ...p, warn: f(p.warn ?? 30), rateLimit: f(p.rateLimit ?? 50), ban: f(p.ban ?? 80) } };
        }
        memoBase = c;
        memoEffects = e;
        memoOut = out;
        return out;
    }

    // ---- Threat scoring (dasiiShield), off by default ----
    const threatScore = createThreatScore({ getSettings: effectiveConfig });
    timers.push(setInterval(() => threatScore.sweep(), 60000));
    // The dpsession id of a request without creating one.
    function sessionIdFor(ip, req) {
        const ua = String(req.headers['user-agent'] || 'unknown').slice(0, MAX_FINGERPRINT_PART);
        return dpSessions.get(`${ip}|${ua}|${String(req.headers['accept-language'] || 'unknown').slice(0, 128)}`);
    }

    // ---- Rule engine: built-in packs plus user rules ----
    const ruleStore = createRuleStore({
        file: path.join(dataDir, 'rules.json'),
        historyFile: path.join(dataDir, 'rules-history.json'),
        log,
        validateOptions: () => ({ messageKeys: Object.keys(loadLocale('tr').proxy.ruleMessages || {}), normalizeHost }),
    });
    ruleStore.load();
    const ruleEngine = createRuleEngine({
        getConfig: effectiveConfig,
        getRuleSet: () => ruleStore.get(),
        vhosts,
        botVerifier,
        getSessionAge,
        getScore: (ip, req) => threatScore.get(ip, sessionIdFor(ip, req)),
        onHoneypot(ip) {
            const minutes = cfg().honeypotBanMinutes;
            if (minutes > 0) {
                const durationMs = minutes * 60 * 1000;
                if (lists.ban(ip, { source: 'honeypot', reason: 'honeypot', durationMs })) log.warn('[HONEYPOT BAN]', ip, `${minutes} min`);
            }
        },
        onWafMatch(rule, ctx) {
            threatScore.signal(ctx.ip, 'wafMonitor');
            log.warn('[WAF MONITOR]', rule, ctx.ip, ctx.host || '-');
        },
        onRuleLog(id, ctx) {
            logBlock({ reason: `rule.log:${id}` }, ctx);
        },
    });
    timers.push(setInterval(() => ruleEngine.sweep(), 60000));
    // Everything a workspace runtime shares now exists.
    workspaces.sync();

    // Ring buffer of recent request summaries (no bodies) for rule dry runs.
    const SAMPLE_MAX = 2000;
    const samples = new Array(SAMPLE_MAX);
    let sampleNext = 0;
    let sampleCount = 0;
    function recordSample(req, ctx, whitelisted) {
        samples[sampleNext] = { method: req.method, url: req.url.length > 2048 ? req.url.slice(0, 2048) : req.url, headers: req.headers, client: ctx.client, whitelisted };
        sampleNext = (sampleNext + 1) % SAMPLE_MAX;
        if (sampleCount < SAMPLE_MAX) sampleCount++;
    }
    // Newest first, at most n.
    function recentSamples(n) {
        const out = [];
        for (let i = 1; i <= Math.min(n, sampleCount); i++) out.push(samples[(sampleNext - i + SAMPLE_MAX) % SAMPLE_MAX]);
        return out;
    }

    const pipeline = createPipeline({
        rules: ruleEngine,
        recordSample,
        // Default score policy (off unless threatScore.policy.enabled).
        scorePolicy(ip, req, live) {
            const p = threatScore.policy(ip, sessionIdFor(ip, req), live);
            if (!p) return null;
            if (p.level === 'ban') {
                if (live && lists.ban(ip, { source: 'score', reason: `score ${Math.round(p.score)}`, durationMs: p.durationMs })) log.warn('[SCORE BAN]', ip, Math.round(p.score));
                return { result: 'match', detail: `ban:${Math.round(p.score)}`, decision: { action: 'reject', status: 403, reason: 'score.ban' } };
            }
            if (p.level === 'rateLimit' && p.limited) return { result: 'match', detail: `rateLimit:${Math.round(p.score)}`, decision: { action: 'reject', status: 429, reason: 'score.rateLimit' } };
            return { result: p.level === 'warn' ? 'monitor' : 'pass', detail: `${p.level}:${Math.round(p.score)}` };
        },
        ipResolver,
        lists,
        vhosts,
        rateLimiter,
        workspaces,
        // Status page hosts are not routes; a catch-all must not take them.
        reservedHost: (host) => statusPage.matches(host) || Boolean(workspaces.statusFor(host)),
        globalLimiter: { isLimited: (ip) => globalLimiter.hit(ip).limited },
        getConfig: cfg,
        dashboardPort: () => dashboardPort,
        onBlock(decision, ctx) {
            metrics.requestBlocked(decision.reason, ctx.ip);
            if (ctx.ws) ctx.ws.metrics.requestBlocked(decision.reason, ctx.ip);
            else if (ownedByDefault(ctx)) defaultMetrics.requestBlocked(decision.reason, ctx.ip);
            if (ctx.ip && decision.reason !== 'score.ban' && decision.reason !== 'score.rateLimit') threatScore.signalForReason(decision.reason, ctx.ip);
            if (decision.reason !== 'host.unknown') logBlock(decision, ctx);
        },
    });

    function sendRejection(res, decision) {
        const ctx = decision.ctx;
        // Cheap rejection (P11): clients already banned, scanners and direct
        // non-Cloudflare hits get a tiny body instead of the full page; the
        // request ID is still there to contest a block. The connection stays
        // open: behind Cloudflare, closing it would only make the edge
        // reconnect to the origin.
        const fx = attack.effects();
        if (fx) {
            // Under attack: banned clients get no answer at all, and clients
            // that reached us directly (not via Cloudflare) lose keep-alive.
            if (fx.dropBanned && decision.reason === 'blacklist') return res.socket.destroy();
            if (fx.shortKeepAlive && !(ctx.client && ctx.client.viaCloudflare)) res.setHeader('Connection', 'close');
        }
        if (CHEAP_REJECT.has(decision.reason)) {
            res.writeHead(decision.status, {
                'Cache-Control': 'no-store',
                'X-Request-Id': ctx.requestId,
                'Content-Type': 'text/plain; charset=utf-8',
            });
            return res.end(t('proxy.blockedShort', { requestId: ctx.requestId }) + '\n');
        }
        if (decision.textKey) {
            res.writeHead(decision.status, {
                'Cache-Control': 'no-store',
                'X-Request-Id': ctx.requestId,
                'Content-Type': 'text/plain; charset=utf-8',
            });
            return res.end(t(decision.textKey));
        }
        return sendError(res, decision.status, ctx, decision.allow ? { Allow: decision.allow } : {});
    }

    function securityHeaders(route) {
        const h = {
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer',
            'Permissions-Policy': 'geolocation=(), camera=()',
        };
        // Upstream values win; per-route frameOptions replaces the v2 global DENY.
        const frame = route.options.frameOptions || 'DENY';
        if (frame !== 'off') h['x-frame-options'] = frame;
        return h;
    }

    function proxyHandler(req, res) {
        // ACME HTTP-01 answers come first (only while an issuance runs).
        if (tlsManager.answerChallenge(req, res)) return;
        if (tlsManager.clientRejected(req.socket)) return req.socket.destroy();
        const reqStartTime = Date.now();
        metrics.requestStarted();
        let proxied = false;
        let finishedHost = null;
        // The workspace runtime that owns the host; null for the default workspace.
        let ws = null;
        // A request to one of the default workspace's routes.
        let ownDefault = false;
        // Visitor country (trusted only via Cloudflare) and whether the request was blocked.
        let country = 'XX';
        let rejected = false;
        res.once('close', () => {
            // Platform totals count every request; per-host numbers of another
            // workspace are kept only in that workspace's own metrics.
            metrics.requestFinished(res.statusCode, Date.now() - reqStartTime, ws ? null : finishedHost, proxied);
            if (ws) ws.metrics.requestFinished(res.statusCode, Date.now() - reqStartTime, finishedHost, proxied);
            else if (ownDefault) defaultMetrics.requestFinished(res.statusCode, Date.now() - reqStartTime, finishedHost, proxied);
            countCountry(metrics, 'platform', country, rejected);
            if (ws) countCountry(ws.metrics, `ws:${ws.id}`, country, rejected);
            else if (ownDefault) countCountry(defaultMetrics, 'default', country, rejected);
            if (proxied) {
                attackWindow.proxied++;
                if (res.statusCode >= 500) attackWindow.s5xx++;
            }
            if (proxied && res.statusCode >= 400 && threatScore.enabled()) threatScore.signal(decision.ctx.ip, res.statusCode >= 500 ? 'error5xx' : 'error4xx');
            if (proxied && !decision.ctx.upstreamFailed && res.headersSent) health.markSuccess(finishedHost);
        });

        const decision = pipeline.evaluate(req);
        finishedHost = decision.ctx.matchHost || decision.ctx.host;
        country = countryOf(decision.ctx.client, req.headers['cf-ipcountry']);
        // Every answer other than proxying was counted as blocked (onBlock).
        rejected = decision.action !== 'proxy';
        attackWindow.requests++;
        if (decision.action !== 'proxy') attackWindow.blocked++;
        if (decision.ctx.ip && attackWindow.ips.size < 100000) attackWindow.ips.add(decision.ctx.ip);
        const ctx = decision.ctx;
        ctx.requestId = crypto.randomUUID();
        res.setHeader('X-Request-Id', ctx.requestId);
        ws = ctx.ws || null;
        if (ws) {
            ws.metrics.requestStarted();
            if (ctx.ip) ws.sawClient(ctx.ip);
        } else if (ownedByDefault(ctx)) {
            ownDefault = true;
            defaultMetrics.requestStarted();
        }
        // A workspace's status page lives on a host that is not a route; its
        // requests belong to that workspace, not to the default one.
        const statusOwner = !ws && decision.reason === 'host.unknown' ? workspaces.statusFor(ctx.host) : null;
        // A request id resolves only in the workspace that served the request.
        (ws || statusOwner || { decisions }).decisions.record(ctx.requestId, decision, req);
        const { ip, host, route } = ctx;

        // The dpsession API lives on its own domain, which need not be a vhost.
        // It only runs after the IP, blacklist, origin and rate-limit checks.
        if ((decision.action === 'proxy' || decision.reason === 'host.unknown') && dpSessionApi.matches(req, host)) {
            return dpSessionApi.handle(req, res, ip);
        }
        // The public status page also has its own host name (not a route).
        if (decision.reason === 'host.unknown' && statusPage.matches(host)) return statusPage.handle(req, res);
        if (statusOwner) return statusOwner.statusPage.handle(req, res);
        if (decision.action === 'reject') return sendRejection(res, decision);
        // Rule actions: drop closes the socket without an answer; redirect
        // sends the validated location.
        if (decision.action === 'drop') return res.socket.destroy();
        if (decision.action === 'redirect') {
            res.writeHead(decision.status, { Location: decision.location, 'Cache-Control': 'no-store', 'Content-Length': '0' });
            return res.end();
        }
        const target = ctx.routeOverride || route;
        const targetHost = ctx.routeOverrideHost || ctx.matchHost || host;

        const maxBody = route.options.maxBodyBytes ?? cfg().maxBodyBytes;
        const declared = Number(req.headers['content-length'] || 0);
        if (maxBody && declared > maxBody) return sendError(res, 413, ctx, { Connection: 'close' });

        // Sessions and access logs live with the workspace that owns the host.
        const dpSessionId = ws ? ws.sessions.get(ip, req) : getDpSession(ip, req);
        ctx.sessionId = dpSessionId;
        ctx.routeHost = targetHost;
        threatScore.observe(ip, req);
        if (cfg().enableAccessLogs) {
            if (!ws) logRequest(ip, req.method, host, req.url, dpSessionId);
            else if (ws.settings.get().enableAccessLogs) ws.logRequest(ip, req.method, host, req.url, dpSessionId);
        }

        if (pluginHost.active()) {
            const blocked = pluginHost.checkRequest({ ip, host, method: req.method, path: req.url, headers: req.headers, workspaceId: ws ? ws.id : 'default' });
            if (blocked) {
                rejected = true;
                metrics.requestBlocked(`plugin.${blocked.plugin}`, ip);
                if (ws) ws.metrics.requestBlocked(`plugin.${blocked.plugin}`, ip);
                else if (ownDefault) defaultMetrics.requestBlocked(`plugin.${blocked.plugin}`, ip);
                return sendError(res, blocked.status, ctx);
            }
        }

        ctx.responseHeaders = securityHeaders(route);
        ctx.maxBodyBytes = maxBody;
        // Circuit breaker: a target known to be down fails fast.
        if (health.isDown(targetHost) || balancer.routeDown(target)) return sendError(res, 502, ctx);
        ctx.compress = compressionFor(target, ctx);
        const scheme = ctx.client && ctx.client.viaCloudflare ? (/"scheme":"http"/.test(String(req.headers['cf-visitor'] || '')) ? 'http' : 'https') : req.socket.encrypted ? 'https' : 'http';
        // Keyed by the visitor's host, not the route's: a catch-all route serves
        // many subdomains whose pages differ, and one must never get another's.
        const cached = microcache.lookup(req, target, ctx.routeOverrideHost || host, { scheme, rewritten: Boolean(ctx.requestHeaderOverrides), owner: ws ? ws.id : null, budget: ws ? ws.meta.quotas.cacheMB * 1048576 : 0 });
        if (cached) {
            ctx.cacheHeader = cached.settings.header;
            if (cached.type === 'hit') {
                sendCached(req, res, ctx, cached.entry, 'HIT');
                if (cached.refresh) refreshInBackground(req, target, ctx, cached.refresh);
                return;
            }
            if (cached.type === 'wait') {
                return cached.promise.then((entry) => {
                    if (res.destroyed) return;
                    if (entry && microcache.matches(entry, req)) return sendCached(req, res, ctx, entry, 'COALESCED');
                    // No usable answer: this request goes upstream and needs a slot like any other.
                    return admitAndForward();
                });
            }
            if (cached.type === 'miss') ctx.cacheCapture = cached.capture;
            else if (ctx.cacheHeader) res.setHeader('X-Dasii-Cache', 'BYPASS');
        }
        return admitAndForward();

        // Admission (dasiiATR) before forwarding. Cache hits never take a slot.
        function admitAndForward() {
            // Connection quota of the workspace (0: none).
            if (ws) {
                if (!ws.acquire()) {
                    if (ctx.cacheCapture) ctx.cacheCapture.abort();
                    rejected = true;
                    metrics.requestBlocked('workspace.connections', ip);
                    ws.metrics.requestBlocked('workspace.connections', ip);
                    return sendError(res, 503, ctx, { 'Retry-After': '1' });
                }
                res.once('close', ws.release);
            }
            const adm = atr.admit(targetHost, target);
            const go = (a) => {
                if (a && !a.ok) {
                    if (ctx.cacheCapture) ctx.cacheCapture.abort();
                    rejected = true;
                    metrics.requestBlocked(`atr.${a.reason}`, ip);
                    if (ws) ws.metrics.requestBlocked(`atr.${a.reason}`, ip);
                    else if (ownDefault) defaultMetrics.requestBlocked(`atr.${a.reason}`, ip);
                    return sendError(res, 503, ctx, { 'Retry-After': String(a.retryAfter) });
                }
                if (a) res.once('close', a.release);
                if (res.destroyed) return a && a.release();
                proxied = true;
                forwarder.web(req, res, target, ctx);
            };
            if (adm && typeof adm.then === 'function') return adm.then(go);
            return go(adm);
        }
    }
    const proxyServer = http.createServer(proxyHandler);

    // Upgraded (WebSocket) sockets are not covered by closeAllConnections(),
    // so track every client socket to be able to shut down cleanly.
    const clientSockets = new Set();

    // Per-IP cap on open WebSocket connections (B16).
    const wsPerIp = new Map();
    function onUpgrade(req, socket, head) {
        if (tlsManager.clientRejected(socket)) return socket.destroy();
        socket.on('error', (e) => log.warn('[WS SOCKET ERROR]', e.code || e.message));
        const decision = pipeline.evaluate(req);
        decision.ctx.requestId = crypto.randomUUID();
        (decision.ctx.ws ? decision.ctx.ws.decisions : decisions).record(decision.ctx.requestId, decision, req);
        const reject = (status) =>
            socket.end('HTTP/1.1 ' + status + ' ' + http.STATUS_CODES[status] + '\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
        if (decision.action === 'reject') return reject(decision.status);
        if (decision.action === 'drop') return socket.destroy();
        if (decision.action === 'redirect') {
            return socket.end(`HTTP/1.1 ${decision.status} ${http.STATUS_CODES[decision.status]}\r\nLocation: ${decision.location}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
        }
        const ip = decision.ctx.ip;
        const open = wsPerIp.get(ip) || 0;
        if (open >= (cfg().maxWebSocketsPerIp || 50)) return reject(429);
        wsPerIp.set(ip, open + 1);
        socket.once('close', () => {
            const n = (wsPerIp.get(ip) || 1) - 1;
            if (n <= 0) wsPerIp.delete(ip);
            else wsPerIp.set(ip, n);
        });
        decision.ctx.routeHost = decision.ctx.routeOverrideHost || decision.ctx.matchHost || decision.ctx.host;
        if (health.isDown(decision.ctx.routeHost) || balancer.routeDown(decision.ctx.routeOverride || decision.ctx.route)) return reject(502);
        forwarder.ws(req, socket, head, decision.ctx.routeOverride || decision.ctx.route, decision.ctx);
    }

    // Timeouts, limits, socket tracking and WebSocket upgrades for every
    // proxy listener (HTTP and HTTPS).
    function wireProxyServer(server) {
        // Timeouts and limits (B16). keepAliveTimeout stays above Cloudflare's
        // usual reuse so the origin does not drop sockets Cloudflare still uses.
        server.keepAliveTimeout = 75000;
        server.headersTimeout = 80000;
        server.requestTimeout = 300000;
        server.maxHeadersCount = 200;
        server.on('clientError', (err, socket) => {
            if (socket.writable && !socket.destroyed) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
            else socket.destroy();
        });
        server.on('connection', (socket) => {
            clientSockets.add(socket);
            metrics.connectionOpened();
            socket.on('close', () => {
                clientSockets.delete(socket);
                metrics.connectionClosed();
            });
        });
        server.on('upgrade', onUpgrade);
    }
    wireProxyServer(proxyServer);

    // ---- Dashboard ----
    const cloudflare = createCloudflareClient({ getConfig: cfg, log, baseUrl: options.cloudflareBaseUrl });

    // Cloudflare ban sync (leader only; dry-run unless mode is apply).
    const banSync = createBanSync({ getConfig: cfg, request: cloudflare.request, listBans: () => banStore.list(), log });
    if (!follower) {
        let lastSync = 0;
        const timer = setInterval(() => {
            const s = banSync.settings();
            if (!s.enabled || Date.now() - lastSync < s.intervalMinutes * 60000) return;
            lastSync = Date.now();
            banSync
                .run({ apply: true })
                .then((st) => {
                    if (st.mode === 'dry-run' && st.plan && st.plan.drift > 0) notifier.notify('cloudflare.drift', 'global', { create: st.plan.create.length, delete: st.plan.delete.length });
                })
                .catch(() => {});
        }, 60000);
        timer.unref();
        timers.push(timer);
    }
    const audit = createAuditLog({ file: path.join(dataDir, 'audit.log'), log });
    writers.push(audit);
    // Stale-while-revalidate: refetch once without a client attached.
    function refreshInBackground(req, route, ctx, capture) {
        const fake = new (require('stream').Writable)({ write: (c, e, cb) => cb() });
        fake.headersSent = false;
        fake.writeHead = () => {
            fake.headersSent = true;
        };
        fake.setHeader = () => {};
        const bgCtx = { ...ctx, cacheCapture: capture, compress: null, requestId: `${ctx.requestId}-refresh` };
        const bgReq = { method: 'GET', url: req.url, headers: { ...req.headers }, socket: req.socket };
        forwarder.web(bgReq, fake, route, bgCtx);
    }

    // Reload routes and drop agents and balancer state of upstreams that
    // are gone.
    function reloadVhosts() {
        vhosts.load();
        // A host that now exists in the default workspace leaves the index.
        workspaces.reindex();
        const keep = new Set();
        for (const [, r] of workspaces.allRoutes.entries()) {
            if (!r) continue;
            if (r.maintenance) continue;
            for (const u of r.upstreams) keep.add(u.key);
            if (r.canary) keep.add(r.canary.upstream.key);
        }
        forwarder.prune(keep);
        balancer.forget(keep);
    }

    // ---- Attack mode: sampling, transitions, effects ----
    const attackWindow = { requests: 0, blocked: 0, proxied: 0, s5xx: 0, newSessions: 0, remoteIps: 0, ips: new Set() };
    const loopDelay = monitorEventLoopDelay({ resolution: 20 });
    loopDelay.enable();
    let lastSample = Date.now();
    function attackTick() {
        const t = Date.now();
        const secs = Math.max(0.001, (t - lastSample) / 1000);
        lastSample = t;
        const w = attackWindow;
        const m = {
            rps: w.requests / secs,
            // Followers' unique IPs are summed; one IP on two workers counts twice.
            uniqueIps: (w.ips.size + w.remoteIps) / secs,
            newSessions: w.newSessions / secs,
            blockRatio: w.requests ? w.blocked / w.requests : 0,
            upstream5xxRatio: w.proxied ? w.s5xx / w.proxied : 0,
            eventLoopDelayMs: loopDelay.percentile(99) / 1e6,
        };
        loopDelay.reset();
        w.requests = w.blocked = w.proxied = w.s5xx = w.newSessions = w.remoteIps = 0;
        w.ips.clear();
        attack.sample(m);
        return m;
    }
    const attackSampleSeconds = Math.max(1, Math.min(60, (cfg().attackMode && cfg().attackMode.sampleSeconds) || 5));
    if (options.attackSampling !== false && !follower) {
        const timer = setInterval(attackTick, attackSampleSeconds * 1000);
        timer.unref();
        timers.push(timer);
    }

    // Cloudflare level to restore when the attack ends; persisted so a
    // restart in the middle of an attack still restores it.
    const attackStatePath = path.join(dataDir, 'attack-state.json');
    let cfRestore = readJson(attackStatePath, {}).value?.cloudflareRestore || null;
    function saveAttackState() {
        const st = attack.status();
        writeFileAtomic(attackStatePath, JSON.stringify({ state: st.state, since: st.since, override: st.override, cloudflareRestore: cfRestore, workspaceRestore: Object.fromEntries(wsRestore), history: st.history.slice(0, 20) }, null, 2)).catch((e) =>
            log.error('[ATTACK] state save failed:', e.message)
        );
    }
    async function restoreCloudflare() {
        if (!cfRestore) return true;
        const ok = await cloudflare.setSecurityLevel(cfRestore);
        if (ok) {
            log.info('[ATTACK] Cloudflare security level restored to', cfRestore);
            cfRestore = null;
            saveAttackState();
        }
        return ok;
    }
    // Restores that failed are retried every minute until they succeed.
    timers.push(
        setInterval(() => {
            if (cfRestore && !attack.active()) restoreCloudflare();
        }, 60000)
    );
    async function onAttackTransition(from, to, info) {
        const wasActive = from === 'attack' || from === 'recovering';
        const isActive = to === 'attack' || to === 'recovering';
        audit.record('attack.transition', null, { from, to, reasons: info.reasons.join(','), manual: info.manual });
        log.warn('[ATTACK]', from, '->', to, info.reasons.join(','));
        const summary = { from: t(`notify.attackStates.${from}`), to: t(`notify.attackStates.${to}`), peakRps: Math.round(info.peak.rps), peakBlockRatio: `${Math.round(info.peak.blockRatio * 100)}%` };
        if (to === 'elevated') notifier.notify('attack.elevated', 'global', summary);
        if (to === 'attack' && from === 'recovering') notifier.notify('attack.escalated', 'global', summary);
        else if (to === 'attack') notifier.notify('attack.started', 'global', summary);
        if (to === 'normal' && wasActive) notifier.notify('attack.ended', 'global', summary);
        // Each workspace hears about the attack on its own channels, with its
        // own numbers; and switches its own Cloudflare zone only if it asked to.
        for (const rt of workspaces.list()) {
            const m = rt.metrics.snapshot();
            const own = { from: summary.from, to: summary.to, peakRps: Math.round(m.window.requestsPerSecond || 0), peakBlockRatio: `${m.window.requestsPerSecond ? Math.round(((m.window.blockedPerSecond || 0) / m.window.requestsPerSecond) * 100) : 0}%` };
            if (to === 'elevated') rt.notifier.notify('attack.elevated', 'global', own);
            if (to === 'attack') rt.notifier.notify(from === 'recovering' ? 'attack.escalated' : 'attack.started', 'global', own);
            if (to === 'normal' && wasActive) rt.notifier.notify('attack.ended', 'global', own);
            workspaceUnderAttack(rt, isActive, wasActive).catch((e) => log.error('[ATTACK] workspace Cloudflare level:', rt.id, e.message));
        }
        saveAttackState();
        broadcastAttack();
        const fx = attack.status().effects;
        if (isActive && !wasActive && fx.cloudflareUnderAttack) {
            const prev = await cloudflare.getSecurityLevel();
            if (prev && prev !== 'under_attack') {
                cfRestore = cfRestore || prev;
                saveAttackState();
                await cloudflare.setSecurityLevel('under_attack');
            }
        }
        if (!isActive && wasActive) await restoreCloudflare();
    }
    // Cloudflare "Under Attack" for one workspace: only when that workspace
    // switched it on, with that workspace's token and zone. The level to go
    // back to is kept with the platform's attack state file.
    const wsRestore = new Map(Object.entries(readJson(attackStatePath, {}).value?.workspaceRestore || {}));
    async function workspaceUnderAttack(rt, isActive, wasActive) {
        const s = rt.settings.get();
        if (isActive && !wasActive && s.attackCloudflare === true && s.enableCloudflare && s.cfApiToken && s.cfZoneId) {
            const prev = await rt.cloudflare.getSecurityLevel();
            if (prev && prev !== 'under_attack') {
                if (!wsRestore.has(rt.id)) wsRestore.set(rt.id, prev);
                saveAttackState();
                await rt.cloudflare.setSecurityLevel('under_attack');
            }
        }
        if (!isActive && wsRestore.has(rt.id) && (await rt.cloudflare.setSecurityLevel(wsRestore.get(rt.id)))) {
            wsRestore.delete(rt.id);
            saveAttackState();
        }
    }
    // Restores that failed are retried with the platform's, every minute.
    timers.push(
        setInterval(() => {
            if (attack.active()) return;
            for (const id of wsRestore.keys()) {
                const rt = workspaces.get(id);
                if (!rt) wsRestore.delete(id);
                else workspaceUnderAttack(rt, false, true).catch(() => {});
            }
        }, 60000)
    );
    function setAttackOverride(mode, who) {
        const st = attack.setOverride(mode, who);
        saveAttackState();
        broadcastAttack();
        return st;
    }
    function broadcastAttack() {
        if (!clusterRole || follower) return;
        const st = attack.status();
        clusterRole.send({ type: 'attack', state: st.state, since: st.since, override: st.override });
    }
    // CLI control: attack-control.json { mode: 'on' | 'off' | 'auto' }.
    const attackControlPath = path.join(dataDir, 'attack-control.json');
    let lastControl = null;
    function readAttackControl() {
        const { value } = readJson(attackControlPath, null);
        if (!value || typeof value.mode !== 'string' || !value.at || value.at === lastControl) return;
        lastControl = value.at;
        const mode = value.mode === 'auto' ? null : value.mode;
        if (mode === 'on' || mode === 'off' || mode === null) setAttackOverride(mode, 'cli');
    }
    if (!follower) readAttackControl();

    // ---- Cluster: snapshots to the leader, messages from the supervisor ----
    const workerSnapshots = new Map(); // slot -> last snapshot (leader only)
    function ownSnapshot() {
        return {
            slot: clusterRole.slot,
            role: clusterRole.role,
            pid: process.pid,
            time: Date.now(),
            requests: metrics.snapshot().totals.requests,
            rssBytes: process.memoryUsage().rss,
            inFlight: atr.status().inFlight,
        };
    }
    // Followers hand their attack window to the leader and start a new one.
    function takeWindow() {
        const w = attackWindow;
        const out = { requests: w.requests, blocked: w.blocked, proxied: w.proxied, s5xx: w.s5xx, newSessions: w.newSessions, ips: w.ips.size };
        w.requests = w.blocked = w.proxied = w.s5xx = w.newSessions = 0;
        w.ips.clear();
        return out;
    }
    const count = (v) => (Number.isInteger(v) && v > 0 ? v : 0);
    // A follower's country counts since its last snapshot, by scope.
    function takeCountries() {
        if (!countryDeltas || !countryDeltas.size) return undefined;
        const out = {};
        for (const [scope, d] of countryDeltas) out[scope] = d.take();
        countryDeltas.clear();
        return out;
    }
    // The leader adds them to the metrics of the same scope; a workspace it
    // does not know (deleted meanwhile) is skipped.
    function mergeCountries(c) {
        if (!c || typeof c !== 'object' || Array.isArray(c)) return;
        for (const [scope, counts] of Object.entries(c).slice(0, 10000)) {
            const rt = scope.startsWith('ws:') ? workspaces.get(scope.slice(3)) : null;
            const target = scope === 'platform' ? metrics : scope === 'default' ? defaultMetrics : rt ? rt.metrics : null;
            if (target) target.mergeCountries(counts);
        }
    }
    function onClusterMessage(msg) {
        if (!msg || typeof msg !== 'object') return;
        if (msg.type === 'reload') return reload();
        if (follower) {
            if (msg.type === 'acme') tlsManager.applyRemoteChallenge(msg);
            else if (msg.type === 'attack') attack.mirror(msg);
            else if (msg.type === 'unban' && typeof msg.target === 'string') {
                pendingBans.delete(msg.target);
                banStore.remove(msg.target);
            }
            return;
        }
        if (msg.type === 'ban' && typeof msg.workspace === 'string' && typeof msg.target === 'string' && msg.opts && typeof msg.opts === 'object') {
            // A follower's automatic ban inside a workspace.
            const rt = workspaces.get(msg.workspace);
            if (rt) rt.bans.ban(msg.target, msg.opts);
        } else if (msg.type === 'ban' && typeof msg.target === 'string' && msg.opts && typeof msg.opts === 'object') {
            if (banStore.ban(msg.target, msg.opts)) emitEvent('ban.created', { target: msg.target, source: String(msg.opts.source || ''), reason: String(msg.opts.reason || '') });
        }
        else if (msg.type === 'hello') broadcastAttack();
        else if (msg.type === 'snapshot' && Number.isInteger(msg.slot)) {
            const { window: w, countries, ...rest } = msg;
            workerSnapshots.set(msg.slot, rest);
            mergeCountries(countries);
            if (w && typeof w === 'object') {
                attackWindow.requests += count(w.requests);
                attackWindow.blocked += count(w.blocked);
                attackWindow.proxied += count(w.proxied);
                attackWindow.s5xx += count(w.s5xx);
                attackWindow.newSessions += count(w.newSessions);
                attackWindow.remoteIps += count(w.ips);
            }
        }
    }
    function workersStatus() {
        if (!clusterRole) return null;
        const t = Date.now();
        const own = ownSnapshot();
        const list = [own];
        for (const [slot, s] of workerSnapshots) {
            if (t - s.time > 15000) workerSnapshots.delete(slot);
            else if (slot !== own.slot) list.push({ slot, role: s.role, pid: s.pid, time: s.time, requests: s.requests, rssBytes: s.rssBytes, inFlight: s.inFlight });
        }
        return list.sort((a, b) => a.slot - b.slot);
    }
    if (clusterRole) {
        clusterRole.onMessage(onClusterMessage);
        if (follower) {
            const timer = setInterval(() => clusterRole.send({ type: 'snapshot', ...ownSnapshot(), window: takeWindow(), countries: takeCountries() }), options.snapshotIntervalMs || 2000);
            timer.unref();
            timers.push(timer);
        }
    }

    const setupTokenFile = path.join(dataDir, 'setup-token');

    // ---- Public status page (off by default) ----
    const statusPage = createStatusPage({
        getConfig: cfg,
        normalizeHost,
        attackActive: () => attack.active(),
        stateOf(domain) {
            const r = vhosts.get(domain);
            if (!r) return 'unknown';
            if (r.maintenance) return 'maintenance';
            if (health.isDown(domain) || balancer.routeDown(r)) return 'down';
            return health.statusOf(domain) === 'up' ? 'up' : 'unknown';
        },
    });
    {
        const timer = setInterval(() => statusPage.tick(), 60000);
        timer.unref();
        timers.push(timer);
    }

    const auth = createAuth();
    // API tokens are read and written by the leader (the dashboard owner).
    const tokens = createTokenStore({ file: path.join(dataDir, 'api-tokens.json'), log });
    if (!follower) writers.push(tokens);
    const authSweep = setInterval(() => {
        auth.sweep();
        accounts.sweep();
    }, 60 * 1000);
    authSweep.unref();
    timers.push(authSweep);

    const dashboardServer = createDashboardServer({
        settings,
        auth,
        sseIntervalMs: options.sseIntervalMs,
        registry,
        accounts,
        repo,
        workspaces,
        // The owner of a workspace is told (on the workspace's own channels)
        // when the platform owner opens its logs. On unless either side
        // switched it off.
        onAdminAccess(rt, info) {
            const logs = ['/access-logs', '/sessions/logs', '/sessions/list', '/sessions', '/decisions', '/decision'];
            if (!logs.includes(info.path)) return;
            if ((cfg().multiUser || {}).notifyAdminAccess === false || rt.settings.get().notifyAdminAccess === false) return;
            rt.notifier.notify('admin.access', info.path, { actor: info.actor, resource: info.path, ...(info.query ? { filter: info.query } : {}) });
        },
        // Advisory check when the platform owner assigns a route: the port is
        // outside the workspace's list, or a route of another workspace
        // already points at it. Says nothing about whose route that is.
        portWarning(rt, host) {
            const route = rt.vhosts.get(host);
            if (!route || route.maintenance || !route.port) return null;
            const port = route.port;
            const allowed = rt.meta.portAllowlist;
            const inList = allowed.some((item) => {
                const [from, to] = String(item).split('-').map(Number);
                return port >= from && port <= (to || from);
            });
            if (allowed.length && !inList) return { code: 'port.outsideAllowlist', message: t('errors.port_outsideAllowlist', { port }) };
            const local = (r) => r && !r.maintenance && r.port === port && (!r.target || ['127.0.0.1', 'localhost', '::1'].includes(r.target.host));
            const elsewhere = vhosts.entries().some(([, r]) => local(r)) || workspaces.list().some((other) => other !== rt && other.vhosts.entries().some(([, r]) => local(r)));
            return elsewhere ? { code: 'port.usedElsewhere', message: t('errors.port_usedElsewhere', { port }) } : null;
        },
        lists,
        vhosts,
        dpSessions: sessionsView,
        log,
        metrics,
        defaultMetrics,
        decisions,
        pipeline,
        ruleStore,
        ruleEngine,
        threatScore,
        balancer,
        microcache,
        atr,
        health,
        attack,
        attackControl: (mode, who) => setAttackOverride(mode, who),
        tls: tlsManager,
        statusPage,
        setupTokenFile,
        plugins: pluginHost,
        tokens,
        dataDir,
        vhostsFile: vhostsPath,
        reloadVhosts: () => reloadVhosts(),
        webhooks,
        // Dashboard/API changes (audit events) go to outbound webhooks; manual
        // bans are emitted by storeBan already.
        onEvent: (event, data) => event !== 'ban.created' && emitEvent(event, data),
        banSync,
        cloudflare,
        notifier,
        workers: clusterRole ? { status: workersStatus, rollingRestart: () => clusterRole.send({ type: 'rollingRestart' }) } : null,
        recentSamples,
        health,
        onVhostRemoved: (domain) => cloudflare.deleteRecords(domain),
        audit,
        reload: () => reload(),
        logsDir,
        assetsDir,
        ipResolver,
        version,
        updater,
        generateApiKey,
        onVhostAdded: (domain, opts) => cloudflare.ensureRecords(domain, opts),
        getDashboardPort: () => dashboardPort,
        isReady: () => ready,
    });

    function detectPublicIp() {
        if (cfg().serverPublicIp) return;
        https
            .get('https://api.ipify.org', (res) => {
                let ip = '';
                res.on('data', (d) => (ip += d));
                res.on('end', () => {
                    const clean = canonicalIp(ip.trim());
                    if (clean && !clean.includes(':')) {
                        try {
                            settings.update({ serverPublicIp: clean });
                            log.info('[AUTO-IP] public IP detected:', clean);
                        } catch (e) {
                            log.error('[AUTO-IP ERROR]', e.message);
                        }
                    }
                });
            })
            .on('error', (e) => log.error('[AUTO-IP ERROR]', e.message));
    }

    function listen(server, port, host) {
        return new Promise((resolve, reject) => {
            server.once('error', reject);
            server.listen(port, host, () => {
                server.off('error', reject);
                resolve(server.address().port);
            });
        });
    }

    let ready = false;
    async function start({
        proxyPort = 80,
        proxyHost = '0.0.0.0',
        dashboardPort: dPort = cfg().dashboardPort,
        dashboardHost = cfg().dashboardHost,
        httpsPort,
        httpsHost,
    } = {}) {
        startWatchers();
        const hs = tlsManager.httpsSettings();
        if (hs.enabled) {
            try {
                httpsServer = https.createServer(tlsManager.serverOptions(), proxyHandler);
                wireProxyServer(httpsServer);
                tlsManager.attach(httpsServer);
                tlsManager.watch();
            } catch (e) {
                // Origin pulls on without a CA: no HTTPS listener (fail closed).
                httpsServer = null;
                log.error('[TLS] HTTPS listener not started:', e.code || e.message);
            }
        }
        if (!follower) {
            const renew = setInterval(() => tlsManager.renewTick(), 12 * 60 * 60 * 1000);
            renew.unref();
            timers.push(renew);
            // Hourly, so a threshold is reported within the hour it is crossed.
            const expiry = setInterval(checkCertExpiry, 60 * 60 * 1000);
            expiry.unref();
            timers.push(expiry);
            const first = setTimeout(() => {
                tlsManager.renewTick();
                checkCertExpiry();
            }, 30000);
            first.unref();
            // clearInterval in close() clears a timeout too.
            timers.push(first);
        }
        if (options.healthChecks !== false) health.start();
        if (updater && options.updateChecks !== false) updater.start();
        if (options.detectPublicIp !== false) detectPublicIp();
        if (options.refreshCloudflareRanges !== false && cfg().cloudflareIpRefresh !== false) {
            ipResolver.refresh();
            const timer = setInterval(() => ipResolver.refresh(), 24 * 60 * 60 * 1000);
            timer.unref();
            timers.push(timer);
        }
        if (!cfg().dashboardPasswordHash && !follower) {
            // First-run wizard: a one-time code in a 0600 file (never logged).
            try {
                if (!fs.existsSync(setupTokenFile)) writeFileAtomicSync(setupTokenFile, `${crypto.randomBytes(9).toString('base64url')}\n`, { mode: 0o600 });
                log.warn('[SETUP] no dashboard password yet: open the dashboard and enter the code from', setupTokenFile, '(or run: node bin/dasiiproxy.js set-password)');
            } catch (e) {
                log.warn('[DASHBOARD] no password set; run: node bin/dasiiproxy.js set-password', e.message);
            }
        }
        const ports = {
            proxy: await listen(proxyServer, proxyPort, proxyHost),
            // Followers do not serve the dashboard.
            dashboard: follower ? null : await listen(dashboardServer, dPort, dashboardHost),
        };
        if (httpsServer) ports.https = await listen(httpsServer, httpsPort === undefined ? hs.port : httpsPort, httpsHost || hs.host);
        dashboardPort = follower ? dPort : ports.dashboard;
        if (clusterRole) clusterRole.send({ type: 'hello', slot: clusterRole.slot });
        ready = true;
        log.info('[START] dasiiproxy', version, 'proxy:', ports.proxy, 'dashboard:', `${dashboardHost}:${ports.dashboard}`);
        return ports;
    }

    // Re-reads config.json, secrets, vhosts.json and blacklist.json (SIGHUP).
    function reload() {
        try {
            settings.load();
        } catch (e) {
            log.error('[CONFIG ERROR]', e.message);
        }
        reloadVhosts();
        reloadBans();
        ruleStore.load();
        reloadWorkspaces();
        workspaces.reloadFiles();
        if (!follower) readAttackControl();
        log.info('[RELOAD] configuration reloaded');
    }

    async function close() {
        for (const timer of timers) clearInterval(timer);
        if (updater) updater.stop();
        loopDelay.disable();
        health.stop();
        for (const w of watchers) w.close();
        forwarder.close();
        const stop = (s) =>
            new Promise((resolve) => {
                if (!s.listening) return resolve();
                s.close(() => resolve());
                s.closeAllConnections();
            });
        tlsManager.close();
        const stopped = Promise.all([stop(proxyServer), stop(dashboardServer), httpsServer ? stop(httpsServer) : null]);
        for (const socket of clientSockets) socket.destroy();
        await stopped;
        metricsWriter.schedule();
        await Promise.all(writers.map((w) => w.flush()));
        await workspaces.close();
        storage.close();
        metrics.close();
        defaultMetrics.close();
    }

    return { proxyServer, dashboardServer, tls: tlsManager, certAlerts, start, close, reload, attackTick, attack, log, ipResolver, settings, auth, registry, accounts, repo, workspaces, pipeline, getConfig: cfg };
}

module.exports = { createApp };
