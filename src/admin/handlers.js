'use strict';

// Admin API handlers that work on one workspace.
//
// createHandlers(b, shared) returns { 'METHOD /api/path': handler } for one
// bundle `b`: the stores of exactly one workspace (src/admin/bundles.js).
// A handler can only reach what is in its bundle, so the handlers built for
// workspace A cannot read or change workspace B. No handler takes a
// workspace id. Who may call which handler is decided before it runs, from
// the route table (src/admin/routes.js).

const os = require('os');
const fs = require('fs');
const path = require('path');
const { t } = require('../i18n');
const { canonicalIp } = require('../security/ip');
const { normalizeTarget } = require('../security/bans');
const { createBanTransferHandlers } = require('./ban-transfer-handlers');
const { RuleError, LIMITS: RULE_LIMITS } = require('../rules/schema');
const { SECRET_KEYS } = require('../config/settings');
const { normalizeHost } = require('../config/vhosts');
const { scopesForDoc, ADMIN_SETTINGS } = require('./tokens');
const { redactUrl } = require('../integrations/webhooks');
const ascode = require('../config/ascode');
const { HttpError, readBody } = require('./http');
const { pageParams, searchParam, matches, pageOf, MAX_PAGE_SIZE } = require('./paging');
const { parseQuery: parseAuditQuery, wantsPage: wantsAuditPage } = require('./audit');
const { UpdateError } = require('../update/manager');
const { roleAtLeast } = require('../workspaces/registry');

// Route options that decide where traffic goes: the platform owner's.
// catchAll decides which host names reach the route, so it is the
// platform owner's like the target (v3.3).
const UPSTREAM_KEYS = ['upstreams', 'balance', 'canary', 'maxSocketsPerUpstream', 'priority', 'maxConcurrent', 'catchAll'];
// Route options a workspace editor may change.
const MEMBER_OPTION_KEYS = ['methods', 'minUserAgentLength', 'errorPages', 'frameOptions', 'timeoutMs', 'wsIdleMs', 'maxBodyBytes', 'honeypot', 'microcache', 'compress', 'maintenance'];

// Settings an extra member of the default workspace may see (v3.2.1):
// the workspace-sized part of the platform's configuration.
const DEFAULT_MEMBER_CONFIG_KEYS = ['ipWhitelist', 'rateLimit', 'rateLimitBanMultiplier', 'enableAccessLogs', 'enableCloudflare', 'statusPage', 'timezone', 'maintenanceMode'];
const MEMBER_ROLES = new Set(['viewer', 'editor', 'owner']);

// How much of today's access log a paged read looks at (the newest part).
const ACCESS_LOG_PAGED_BYTES = 1024 * 1024;

// How long one Cloudflare DNS status lookup is shared (GET /api/v1/cloudflare/dns).
const DNS_STATUS_TTL_MS = 30000;

function createHandlers(b, shared) {
    const { log } = shared;
    const updater = () => {
        if (!b.updater) throw new HttpError(409, 'update.unavailable', t('errors.update.unavailable'));
        return b.updater;
    };
    // UpdateError codes ('update.busy') -> a Turkish API error.
    async function updateCall(fn) {
        try {
            return await fn();
        } catch (e) {
            if (e instanceof UpdateError) throw new HttpError(e.status, e.code, t(`errors.${e.code}`));
            throw e;
        }
    }
    // The shared DNS status lookup: { at, promise } or null.
    let dnsLook = null;
    const cfg = () => b.settings.get();
    // The default workspace is the platform owner's; its extra members
    // (editors and viewers, v3.2.1) work on its data, not on the platform.
    // For them it looks like any other workspace: no facts about the
    // machine, no platform settings, the built-in packs locked.
    const memberOfDefault = (role) => Boolean(b.isDefault) && MEMBER_ROLES.has(role);
    const platformView = (role) => Boolean(b.platform) && !memberOfDefault(role);
    // Platform numbers count every workspace; the members get the default
    // workspace's own. The platform owner gets them too with ?scope=workspace
    // (v3.3), so blocked IPs and per-host numbers of other workspaces can be
    // left out of the owner's own view.
    const wantsWorkspace = (url) => Boolean(url) && url.searchParams.get('scope') === 'workspace';
    const metricsFor = (role, url) => ((memberOfDefault(role) || wantsWorkspace(url)) && b.defaultMetrics) || b.metrics;
    function configView(role) {
        const all = b.settings.publicView();
        if (!memberOfDefault(role)) return all;
        const out = { secrets: {} };
        for (const k of DEFAULT_MEMBER_CONFIG_KEYS) if (k in all) out[k] = all[k];
        return out;
    }

    function todayLogFile() {
        return path.join(b.logsDir, `access-${new Date().toISOString().slice(0, 10)}.log`);
    }

    // Reads at most the last `bytes` of a file (no whole-file reads).
    async function tail(file, bytes = 256 * 1024) {
        let fh;
        try {
            fh = await fs.promises.open(file, 'r');
        } catch {
            return [];
        }
        try {
            const { size } = await fh.stat();
            const start = Math.max(0, size - bytes);
            const buf = Buffer.alloc(size - start);
            await fh.read(buf, 0, buf.length, start);
            const lines = buf.toString('utf8').split('\n');
            if (start > 0) lines.shift(); // first line is probably partial
            return lines.filter((l) => l.trim() !== '');
        } finally {
            await fh.close();
        }
    }

    // Applies a settings patch with the caller's role. A workspace store
    // refuses keys above the role and values above the quota.
    function updateSettings(patch, role) {
        // Second line of defence; the route table already refuses these (DEFAULT_MEMBER_DENIED).
        if (memberOfDefault(role)) throw new HttpError(403, 'forbidden', t('errors.forbidden'));
        try {
            return b.settings.update(patch, { role });
        } catch (e) {
            if (e && e.forbidden) throw new HttpError(403, 'forbidden', t('errors.forbidden'));
            if (e && e.quota) throw new HttpError(409, 'workspace.quota', t('errors.workspace_quota'));
            // Host checks of a workspace (status page) come with their own text.
            if (e && (e.field === 'statusPage.host' || e.field === 'statusPage.routes') && !b.isDefault) throw new HttpError(400, e.field, t(`errors.${e.field.replace('.', '_')}`));
            throw e;
        }
    }
    // The Cloudflare client for a domain: a workspace picks the zone the
    // domain lives in; the platform has one zone.
    const cfFor = (domain) => (b.cloudflareFor ? b.cloudflareFor(domain) : b.cloudflare);

    const routes = {
        'GET /api/status': ({ role }) => {
            const m = metricsFor(role).snapshot();
            return {
            version: b.version,
            // Facts about the machine and the listener are the platform's.
            ...(platformView(role)
                ? { dashboardPort: b.getDashboardPort ? b.getDashboardPort() : null, uptime: Math.floor(process.uptime()), totalMemory: os.totalmem(), freeMemory: os.freemem(), loadAvg: os.loadavg(), cpus: os.cpus().length, connections: m.connections }
                : {}),
            sessions: b.dpSessions.size(),
            totalRequests: m.totals.requests,
            aiBotBlocks: m.blockReasons['bot.blocked'] || 0,
            avgResponseTime: m.window.latencyMs.p50 || 0,
            maintenanceMode: Boolean(cfg().maintenanceMode),
            whitelistCount: cfg().ipWhitelist.length,
            };
        },
        'GET /api/metrics': ({ role, url }) => metricsFor(role, url).snapshot(),
        // "Why was this blocked?": recent decisions and one trace by request ID.
        'GET /api/decisions': ({ url }) => {
            const blockedOnly = url.searchParams.get('blocked') === '1';
            const search = (url.searchParams.get('search') || '').slice(0, 200);
            const paged = pageParams(url, 50);
            if (!paged) return b.decisions.recent({ limit: Math.min(200, Math.max(1, parseInt(url.searchParams.get('limit'), 10) || 50)), blockedOnly, search });
            const { pageSize } = paged;
            let { items, total } = b.decisions.query({ offset: (paged.page - 1) * pageSize, limit: pageSize, blockedOnly, search, withTotal: true });
            const totalPages = Math.max(1, Math.ceil(total / pageSize));
            const page = Math.min(paged.page, totalPages);
            // Past the end: the last page instead of nothing.
            if (page !== paged.page) items = b.decisions.query({ offset: (page - 1) * pageSize, limit: pageSize, blockedOnly, search }).items;
            return { items, total, page, pageSize, totalPages };
        },
        'GET /api/decision': ({ url }) => {
            const entry = b.decisions.get(String(url.searchParams.get('id') || '').trim().toLowerCase());
            if (!entry) throw new HttpError(404, 'decision.notFound', t('errors.decisionNotFound'));
            return entry;
        },
        // What-if: run the current rules on a made-up request. Nothing is
        // counted, logged or banned.
        'POST /api/decisions/test': async ({ req }) => {
            const body = await readBody(req);
            const ip = canonicalIp(body.ip);
            const str = (v, max) => (typeof v === 'string' && v.length <= max ? v : null);
            const url = str(body.url, 8192) || '/';
            const host = str(body.host, 253);
            const method = str(body.method, 16) || 'GET';
            if (!ip || !host || !url.startsWith('/') || !/^[A-Z]+$/.test(method)) {
                throw new HttpError(400, 'whatif.invalid', t('errors.whatIfInvalid'));
            }
            const fake = {
                url,
                method,
                headers: { host, 'user-agent': str(body.userAgent, 1024) || '' },
                socket: { remoteAddress: ip },
            };
            const d = b.evaluate(fake, { dryRun: true, client: { ip, peer: ip, viaCloudflare: true } });
            return { action: d.action, status: d.status || null, reason: d.reason || null, rule: d.rule || null, trace: d.ctx.trace };
        },
        'GET /api/metrics/history': ({ url, role }) => {
            const h = metricsFor(role, url).history(url.searchParams.get('range') || '1h');
            if (!h) throw new HttpError(400, 'range.invalid', t('errors.badRequest'));
            return h;
        },
        // Requests per visitor country over the same ranges, scoped like the
        // other metrics: { range, total, countries: [{ code, requests, blocked }], other }.
        'GET /api/metrics/countries': ({ url, role }) => {
            const raw = url.searchParams.get('limit');
            if (raw !== null && !/^\d{1,3}$/.test(raw)) throw new HttpError(400, 'range.invalid', t('errors.badRequest'));
            // At most the number of codes there are (countries.js clamps too).
            const limit = Math.min(300, Math.max(1, raw === null ? 10 : Number(raw)));
            const c = metricsFor(role, url).countries(url.searchParams.get('range') || '1h', limit);
            if (!c) throw new HttpError(400, 'range.invalid', t('errors.badRequest'));
            return c;
        },

        'GET /api/config': ({ token, role }) => (token && !token.scopes.includes('admin') ? redactSettings(configView(role)) : configView(role)),
        'POST /api/config': async ({ req, token, role }) => {
            const body = await readBody(req);
            // Secrets and sensitive settings only with a session or an admin token.
            if (token && !token.scopes.includes('admin') && Object.keys(body).some((k) => SECRET_KEYS.includes(k) || ADMIN_SETTINGS.has(k))) throw new HttpError(403, 'tokens.scope', t('errors.tokens_scope'));
            // In a workspace an editor may change the day-to-day settings only
            // (the workspace settings store checks each key against the role).
            const changed = updateSettings(body, role);
            log.info('[CONFIG] updated via dashboard:', changed.join(', '), b.isDefault ? '' : b.id);
            return { success: true, config: configView(role) };
        },

        'GET /api/whitelist': () => cfg().ipWhitelist,
        'POST /api/whitelist/add': async ({ req, role }) => {
            const ip = normalizeTarget((await readBody(req)).ip);
            if (!ip) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            updateSettings({ ipWhitelist: [...cfg().ipWhitelist, ip] }, role);
            return { success: true, whitelist: cfg().ipWhitelist };
        },
        'POST /api/whitelist/delete': async ({ req, role }) => {
            const ip = normalizeTarget((await readBody(req)).ip);
            if (!ip) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            updateSettings({ ipWhitelist: cfg().ipWhitelist.filter((x) => x !== ip) }, role);
            return { success: true, whitelist: cfg().ipWhitelist };
        },

        'GET /api/blacklist': () => b.lists.blacklistArray(),
        // Bans with reason, source and expiry (IPs and CIDR ranges).
        // ?search filters by target, reason and source; ?page / ?pageSize
        // page the list, newest first (no paging parameter: every ban).
        'GET /api/bans': ({ url }) => {
            const paged = pageParams(url, 25);
            const q = searchParam(url);
            if (!paged && !q) return b.lists.blacklistEntries();
            const list = b.lists.blacklistEntries().filter((e) => matches(q, [e.target, e.reason, e.source]));
            // Newest first, searched or paged alike.
            list.sort((a, z) => (z.createdAt || 0) - (a.createdAt || 0) || String(a.target).localeCompare(String(z.target)));
            return paged ? pageOf(list, paged) : list;
        },
        'POST /api/bans/add': async ({ req }) => {
            const body = await readBody(req);
            const target = normalizeTarget(body.target);
            if (!target) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            const minutes = body.durationMinutes === undefined || body.durationMinutes === null ? 0 : Number(body.durationMinutes);
            if (!Number.isInteger(minutes) || minutes < 0 || minutes > 525600) throw new HttpError(400, 'ban.duration', t('errors.banDuration'));
            const reason = typeof body.reason === 'string' && body.reason.trim() ? body.reason.trim().slice(0, 200) : 'manual';
            b.lists.ban(target, { source: 'manual', reason, durationMs: minutes ? minutes * 60000 : null });
            return { success: true, bans: b.lists.blacklistEntries() };
        },
        'POST /api/bans/remove': async ({ req }) => {
            const target = normalizeTarget((await readBody(req)).target);
            if (!target || !b.lists.unban(target)) throw new HttpError(404, 'ban.notFound', t('errors.banNotFound'));
            return { success: true, bans: b.lists.blacklistEntries() };
        },
        'POST /api/reload': () => {
            b.reload();
            return { success: true };
        },
        // ---- Attack mode (Saldiri Modu) ----
        'GET /api/v1/attack': () => b.attack.status(),
        'POST /api/v1/attack': async ({ req, ip }) => {
            const mode = (await readBody(req)).mode;
            if (!['on', 'off', 'auto'].includes(mode)) throw new HttpError(400, 'attack.mode', t('errors.attackMode'));
            return { success: true, ...b.attackControl(mode === 'auto' ? null : mode, `admin@${ip}`) };
        },

        // ---- Threat score (dasiiShield) ----
        'GET /api/v1/score': ({ url }) => {
            const ip = canonicalIp(url.searchParams.get('ip'));
            if (!ip) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            const sid = String(url.searchParams.get('session') || '');
            return { ip, ...b.threatScore.explain(ip, /^[0-9a-f-]{36}$/i.test(sid) ? sid : undefined) };
        },
        'GET /api/v1/score/top': () => ({ buckets: b.threatScore.buckets(), top: b.threatScore.top(20) }),
        'POST /api/v1/score/reset': async ({ req }) => {
            const ip = canonicalIp((await readBody(req)).ip);
            if (!ip) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            return { success: true, removed: b.threatScore.reset(ip) };
        },

        // ---- Rule engine (Kural Motoru) ----
        'GET /api/v1/rules': () => rulesView(),
        'POST /api/v1/rules': async ({ req, ip }) => {
            const body = await readBody(req);
            b.ruleStore.create(body, `admin@${ip}`);
            return { success: true, ...rulesView() };
        },
        'POST /api/v1/rules/update': async ({ req, ip }) => {
            const body = await readBody(req);
            b.ruleStore.update(String(body.id), body, `admin@${ip}`);
            return { success: true, ...rulesView() };
        },
        'POST /api/v1/rules/delete': async ({ req, ip }) => {
            b.ruleStore.remove(String((await readBody(req)).id), `admin@${ip}`);
            return { success: true, ...rulesView() };
        },
        // Built-in packs are switched through the settings they stand for.
        'POST /api/v1/rules/toggle': async ({ req, ip, role }) => {
            const body = await readBody(req);
            const id = String(body.id);
            if (id.startsWith('builtin:')) {
                const patch = builtinPatch(id, body);
                // The built-in packs are the platform's; a workspace cannot switch them.
                if (!patch || !platformView(role)) throw new HttpError(409, 'rule.builtin.locked', t('errors.rules.builtinLocked'));
                b.settings.update(patch);
            } else {
                const current = b.ruleStore.get().rules.find((r) => r.id === id);
                if (!current) throw new RuleError('rule.notFound', 'id');
                const next = { ...current };
                if (typeof body.enabled === 'boolean') next.enabled = body.enabled;
                if (body.mode !== undefined) next.mode = body.mode;
                b.ruleStore.update(id, next, `admin@${ip}`);
            }
            return { success: true, ...rulesView() };
        },
        'POST /api/v1/rules/reorder': async ({ req, ip }) => {
            b.ruleStore.reorder((await readBody(req)).order, `admin@${ip}`);
            return { success: true, ...rulesView() };
        },
        'GET /api/v1/rules/versions': () => b.ruleStore.versions(),
        'GET /api/v1/rules/version': ({ url }) => {
            const v = b.ruleStore.version(Number(url.searchParams.get('version')));
            if (!v) throw new RuleError('rule.version.notFound', 'version');
            return v;
        },
        'POST /api/v1/rules/rollback': async ({ req, ip }) => {
            b.ruleStore.rollback(Number((await readBody(req)).version), `admin@${ip}`);
            return { success: true, ...rulesView() };
        },
        // Test one made-up request against the current or a candidate set.
        'POST /api/v1/rules/test': async ({ req }) => {
            const body = await readBody(req);
            const r = body.request || {};
            const ip = canonicalIp(r.ip);
            const str = (v, max) => (typeof v === 'string' && v.length <= max ? v : null);
            const host = str(r.host, 253);
            const url = str(r.url, 8192) || '/';
            const method = str(r.method, 16) || 'GET';
            if (!ip || !host || !url.startsWith('/') || !/^[A-Z]+$/.test(method)) throw new HttpError(400, 'whatif.invalid', t('errors.whatIfInvalid'));
            const fake = { url, method, headers: cleanHeaders(r.headers, host), socket: { remoteAddress: ip } };
            const matched = [];
            const d = b.evaluate(fake, { dryRun: true, client: { ip, peer: ip, viaCloudflare: true }, ruleSet: candidateSet(body), matched });
            return { action: d.action, status: d.status || null, reason: d.reason || null, rule: d.rule || null, trace: d.ctx.trace, matched };
        },
        // Replay recent traffic (summaries only) against a candidate set.
        'POST /api/v1/rules/dry-run': async ({ req }) => {
            const body = await readBody(req);
            const limit = Math.min(2000, Math.max(1, Number.isInteger(body.limit) ? body.limit : 2000));
            const set = candidateSet(body);
            const final = { proxy: 0, reject: 0, drop: 0, redirect: 0 };
            const baseline = { proxy: 0, reject: 0, drop: 0, redirect: 0 };
            const perRule = new Map();
            let changed = 0;
            const list = b.recentSamples(limit);
            for (const s of list) {
                const fake = { url: s.url, method: s.method, headers: s.headers, socket: {} };
                const matched = [];
                const now = b.evaluate(fake, { dryRun: true, client: s.client });
                const then = b.evaluate(fake, { dryRun: true, client: s.client, ruleSet: set, matched });
                baseline[now.action]++;
                final[then.action]++;
                if (now.action !== then.action || now.status !== then.status) changed++;
                for (const m of matched) {
                    const e = perRule.get(m.id) || { id: m.id, mode: m.mode, action: m.action, matches: 0 };
                    e.matches++;
                    perRule.set(m.id, e);
                }
            }
            return { samples: list.length, final, baseline, changed, rules: [...perRule.values()].sort((a, b) => b.matches - a.matches) };
        },

        // No filter and no page: the latest entries from memory, as an array
        // (the answer older clients expect). Otherwise one page of the
        // whole retained log, like every paged list:
        // { items, total, page, pageSize, totalPages }.
        'GET /api/audit': ({ url }) => {
            const sp = url.searchParams;
            if (!wantsAuditPage(sp)) return b.audit.recent(Math.min(500, Math.max(1, parseInt(sp.get('limit'), 10) || 100)));
            const parsed = parseAuditQuery(sp);
            if (parsed.error === 'page') throw new HttpError(400, 'page.invalid', t('errors.pageInvalid', { max: MAX_PAGE_SIZE }));
            if (parsed.error) throw new HttpError(400, 'audit.badQuery', t('errors.auditQuery', { param: t(`errors.auditParam.${parsed.error}`) }));
            return b.audit.query(parsed.query);
        },
        'GET /api/posture': ({ role }) => posture(role),
        // Everything the overview needs in one call (P23).
        'GET /api/summary': ({ role, url }) => summary(role, url),
        // Server-sent events: a summary every few seconds instead of polling.
        'GET /api/events': (ctx) => {
            const { req, res } = ctx;
            if (sseClients.size >= MAX_SSE) throw new HttpError(429, 'events.tooMany', t('errors.tooManyStreams'));
            res.writeHead(200, {
                'Content-Type': 'text/event-stream; charset=utf-8',
                'Cache-Control': 'no-store',
                Connection: 'keep-alive',
                'X-Accel-Buffering': 'no',
            });
            const opened = Date.now();
            let timer = null;
            const stop = () => {
                clearInterval(timer);
                sseClients.delete(res);
            };
            // The session is checked on every push, so logout, password
            // change or expiry ends the stream; streams also have a max age.
            const push = () => {
                if (!ctx.recheck() || Date.now() - opened > SSE_MAX_AGE_MS) {
                    stop();
                    return res.end();
                }
                res.write(`event: summary\ndata: ${JSON.stringify(live(ctx.role, ctx.url))}\n\n`);
            };
            push();
            timer = setInterval(push, SSE_INTERVAL_MS);
            sseClients.add(res);
            req.on('close', stop);
            res.on('error', stop);
        },

        'GET /api/vhosts': () => b.vhosts.toJSON(),
        // Upstreams of every route with their live state (load balancing).
        'GET /api/v1/routes': () =>
            Object.fromEntries(
                b.vhosts
                    .entries()
                    .filter(([, r]) => !r.maintenance)
                    .map(([host, r]) => [host, { balance: r.options.balance || 'round-robin', canary: r.canary ? { label: r.canary.upstream.label, percent: r.canary.percent, stickyBy: r.canary.stickyBy } : null, upstreams: b.balancer.snapshot(r) }])
            ),
        // Replace the upstream settings of a route.
        'POST /api/v1/routes/upstreams': async ({ req, canEditUpstreams, role }) => {
            const body = await readBody(req);
            const current = b.vhosts.get(String(body.domain || '').toLowerCase());
            if (!current || current.maintenance) throw new HttpError(404, 'vhost.notFound', t('errors.domainNotFound'));
            // Where traffic goes is the platform owner's decision; members
            // may only change what is inside the route (cache, compression).
            if (!canEditUpstreams && UPSTREAM_KEYS.some((k) => body[k] !== undefined)) throw new HttpError(403, 'vhost.upstreams.forbidden', t('errors.upstreamsForbidden'));
            // A catch-all needs a domain under a TLD (never "localhost" or "com").
            if (body.catchAll === true && !String(body.domain).includes('.')) throw new HttpError(400, 'vhost.upstreams', t('errors.upstreamsInvalid'));
            const options = { ...current.options };
            for (const k of [...UPSTREAM_KEYS, 'microcache', 'compress']) {
                // null removes a key; that is how a switch returns to its default.
                if (body[k] === null) delete options[k];
                else if (body[k] !== undefined) options[k] = body[k];
            }
            const r = b.vhosts.setOptions(body.domain, options);
            if (!r.ok) throw new HttpError(400, 'vhost.upstreams', t('errors.upstreamsInvalid'));
            b.vhosts.save();
            // Catch-all switched: the "*.<domain>" DNS record follows (only
            // records dasiiproxy made are ever deleted). Not awaited, like
            // the records of a new route. DNS writes are the owner's (like
            // POST /api/v1/cloudflare/dns/sync): for an editor allowed to
            // edit upstreams the DNS page shows the record missing, and the
            // owner fixes it there.
            const was = current.options.catchAll === true;
            const now = options.catchAll === true;
            if (was !== now && roleAtLeast(role, 'owner')) {
                dnsLook = null;
                const cf = cfFor(r.host);
                (now ? cf.ensureWildcard(r.host) : cf.deleteWildcard(r.host)).catch(() => {}).finally(() => (dnsLook = null));
            }
            return { success: true, vhosts: b.vhosts.toJSON() };
        },
        // Microcache statistics and purge (by route, optionally by path prefix).
        'GET /api/v1/cache': () => b.cacheStats(),
        'GET /api/v1/atr': () => b.atr.status(),
        // Config as code (src/config/ascode.js).
        // One secret of this workspace: set, rotate (send the new value) or
        // remove (empty value). The value is never returned or logged.
        'POST /api/v1/secrets': async ({ req, role }) => {
            const body = await readBody(req);
            const name = String(body.name || '');
            if (!(b.secretKeys || []).includes(name) || typeof body.value !== 'string') throw new HttpError(400, 'secret.invalid', t('errors.secret_invalid'));
            updateSettings({ [name]: body.value }, role);
            return { success: true, secrets: b.settings.publicView().secrets };
        },
        // Custom error pages of the workspace (static HTML; the platform's
        // English page is used for every code without one).
        'GET /api/v1/error-pages': () => ({ enabled: Boolean(b.errorPages && cfg().customErrorPages), codes: b.errorPages ? b.errorPages.codes() : [], allowed: b.errorPages ? b.errorPages.allowed : [] }),
        'POST /api/v1/error-pages': async ({ req }) => {
            const body = await readBody(req);
            if (!b.errorPages) throw new HttpError(409, 'errorPages.platform', t('errors.errorPages_platform'));
            const r = b.errorPages.set(Number(body.code), body.html === undefined ? null : body.html);
            if (!r.ok) throw new HttpError(400, `errorPages.${r.error}`, t(`errors.errorPages_${r.error}`));
            return { success: true, codes: b.errorPages.codes() };
        },
        // Prometheus text for this workspace only (workspace tokens).
        'GET /api/v1/metrics/prometheus': ({ res, role }) => {
            res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8', 'Cache-Control': 'no-store' });
            res.end(memberOfDefault(role) && b.defaultMetrics ? b.defaultMetrics.prometheus() : b.prometheusText());
        },
        'GET /api/v1/config/export': ({ token }) => {
            if (b.ascode) {
                const d = b.ascode.exportDoc();
                return token && !token.scopes.includes('admin') ? { ...d, settings: redactSettings(d.settings) } : d;
            }
            const doc = ascode.exportDoc({ settings: b.settings, vhostsFile: b.vhostsFile, ruleStore: b.ruleStore });
            return token && !token.scopes.includes('admin') ? { ...doc, settings: redactSettings(doc.settings) } : doc;
        },
        'POST /api/v1/config/validate': async ({ req }) => {
            if (b.ascode) {
                const r = b.ascode.validate((await readBody(req)).doc);
                return { ok: r.ok, errors: r.errors };
            }
            const { errors, ok } = ascode.validateDoc((await readBody(req)).doc, { ruleStore: b.ruleStore });
            return { ok, errors };
        },
        'POST /api/v1/config/apply': async ({ req, token, ip, canEditUpstreams }) => {
            const body = await readBody(req);
            if (b.ascode) {
                // A workspace document: routes and targets only for the platform owner.
                // A token needs every scope the document touches, as on the platform.
                if (token) for (const sc of scopesForDoc(body.doc)) if (!b.tokens.allows(token, sc)) throw new HttpError(403, 'tokens.scope', t('errors.tokens_scope'));
                const check = b.ascode.validate(body.doc);
                if (!check.ok) throw Object.assign(new HttpError(400, 'ascode.invalid', t('errors.ascode_invalid')), { details: check.errors });
                return b.ascode.apply(check.clean, { platform: canEditUpstreams === 'platform', dryRun: body.dryRun === true, author: token ? 'api' : `admin@${ip}` });
            }
            if (token) for (const sc of scopesForDoc(body.doc)) if (!b.tokens.allows(token, sc)) throw new HttpError(403, 'tokens.scope', t('errors.tokens_scope'));
            const check = ascode.validateDoc(body.doc, { ruleStore: b.ruleStore });
            if (!check.ok) throw Object.assign(new HttpError(400, 'ascode.invalid', t('errors.ascode_invalid')), { details: check.errors });
            const changes = ascode.diffDoc(ascode.exportDoc({ settings: b.settings, vhostsFile: b.vhostsFile, ruleStore: b.ruleStore }), check.clean);
            if (body.dryRun === true) return { ok: true, dryRun: true, changes };
            const done = ascode.apply({ clean: check.clean, settings: b.settings, vhostsFile: b.vhostsFile, ruleStore: b.ruleStore, dataDir: b.dataDir, author: 'api' });
            if (check.clean.vhosts && b.reloadVhosts) b.reloadVhosts();
            return { ok: true, changes, backup: path.basename(done.backupDir) };
        },
        'GET /api/v1/plugins': () => ({ enabled: Boolean((cfg().plugins || {}).enabled), plugins: b.plugins ? b.plugins.status() : [] }),
        'GET /api/v1/webhooks': () => (b.webhooks ? b.webhooks.status() : { hooks: [], queued: 0, recent: [] }),
        // API tokens (dashboard session only; tokens cannot manage tokens).
        'GET /api/v1/tokens': () => ({ tokens: b.tokens.list(), scopes: require('./tokens').SCOPES }),
        'POST /api/v1/tokens': async ({ req }) => {
            const body = await readBody(req);
            try {
                return { success: true, ...b.tokens.create({ name: body.name, scopes: body.scopes, expiresDays: body.expiresDays, ...(b.isDefault ? {} : { role: body.role === undefined ? 'viewer' : body.role }) }) };
            } catch (e) {
                if (typeof e.code === 'string' && e.code.startsWith('tokens.')) throw new HttpError(400, e.code, t(`errors.${e.code.replace('.', '_')}`));
                throw e;
            }
        },
        'POST /api/v1/tokens/revoke': async ({ req }) => {
            const body = await readBody(req);
            if (!b.tokens.revoke(String(body.id || ''))) throw new HttpError(404, 'tokens.notFound', t('errors.tokens_notFound'));
            return { success: true };
        },
        // Cloudflare ban sync: status and plan; sync runs the plan (applies it
        // only when cloudflareBanSync.mode is "apply" and apply is true).
        'GET /api/v1/cloudflare/bans': () => b.banSync.status(),
        'POST /api/v1/cloudflare/bans/sync': async ({ req }) => {
            const body = await readBody(req);
            try {
                return await b.banSync.run({ apply: body.apply === true });
            } catch (e) {
                if (typeof e.code === 'string' && e.code.startsWith('cloudflare.')) throw new HttpError(409, e.code, t(`errors.${e.code.replace('.', '_')}`));
                throw e;
            }
        },
        // DNS state of every route (read-only), and creating missing records.
        // A viewer may read it, and one look costs up to 200 Cloudflare
        // calls, so the answer is shared for a short while and concurrent
        // requests wait for the same lookup (the account's API rate limit
        // stays free for syncs). A sync or a route change drops it.
        'GET /api/v1/cloudflare/dns': () => {
            if (dnsLook && Date.now() - dnsLook.at < DNS_STATUS_TTL_MS) return dnsLook.promise;
            const promise = (async () => {
                const routes = [...b.vhosts.entries()].slice(0, 200);
                const out = [];
                for (const [d, r] of routes) out.push(await cfFor(d).dnsStatus(d, { catchAll: r.options.catchAll === true }));
                return { routes: out };
            })();
            const look = { at: Date.now(), promise };
            dnsLook = look;
            promise.catch(() => {
                if (dnsLook === look) dnsLook = null;
            });
            return promise;
        },
        'POST /api/v1/cloudflare/dns/sync': async ({ req }) => {
            dnsLook = null;
            const body = await readBody(req);
            const domain = String(body.domain || '').toLowerCase();
            const route = b.vhosts.get(domain);
            if (!route) throw new HttpError(404, 'vhost.notFound', t('errors.vhostNotFound'));
            const opts = { catchAll: route.options.catchAll === true };
            return { domain, result: await cfFor(domain).ensureRecords(domain, opts), status: await cfFor(domain).dnsStatus(domain, opts) };
        },
        // Notification center.
        'GET /api/v1/notify': () => b.notifier.status(),
        'POST /api/v1/notify/test': async ({ req }) => {
            const body = await readBody(req);
            const r = b.notifier.test(String(body.channel || ''));
            if (!r.ok) throw new HttpError(400, r.code, t(`errors.${r.code.replace('.', '_')}`));
            return { success: true };
        },
        // Certificates (src/tls). Keys are written to disk and never returned.
        'GET /api/v1/certs': () => b.tls.status(),
        'POST /api/v1/certs': async ({ req }) => {
            const body = await readBody(req);
            try {
                const info = b.tls.store.put(String(body.name || ''), body.cert, body.key);
                b.tls.reload();
                return { success: true, certificate: { name: body.name, ...info } };
            } catch (e) {
                if (typeof e.code === 'string' && e.code.startsWith('certs.')) throw new HttpError(400, e.code, t(`errors.${e.code.replace('.', '_')}`));
                throw e;
            }
        },
        'POST /api/v1/certs/delete': async ({ req }) => {
            const body = await readBody(req);
            if (!b.tls.store.remove(String(body.name || ''))) throw new HttpError(404, 'certs.notFound', t('errors.certs_notFound'));
            b.tls.reload();
            return { success: true };
        },
        'POST /api/v1/certs/origin-pull-ca': async ({ req }) => {
            const body = await readBody(req);
            try {
                return { success: true, ca: b.tls.putOriginPullCa(body.pem) };
            } catch (e) {
                if (typeof e.code === 'string' && e.code.startsWith('certs.')) throw new HttpError(400, e.code, t(`errors.${e.code.replace('.', '_')}`));
                throw e;
            }
        },
        // Starts an ACME issuance in the background; status via GET /api/v1/certs.
        'POST /api/v1/certs/acme': () => {
            const s = b.tls.acmeStatus();
            if (!s.enabled || !s.domains.length) throw new HttpError(409, 'acme.disabled', t('errors.acme_disabled'));
            b.tls.issueNow({ force: true }).catch(() => {});
            return { success: true, started: true };
        },
        // Cluster workers (null list in single-process mode).
        'GET /api/v1/workers': () => ({ cluster: Boolean(b.workers), workers: b.workers ? b.workers.status() : [] }),
        'POST /api/v1/workers/restart': () => {
            if (!b.workers) throw new HttpError(409, 'workers.single', t('errors.workersSingle'));
            b.workers.rollingRestart();
            return { success: true };
        },
        // Version updates (src/update/manager.js). The agent does the
        // install; these only read the state and queue a request.
        'GET /api/v1/updates': () => updater().status(),
        'POST /api/v1/updates/check': () => updateCall(() => updater().check()),
        'POST /api/v1/updates/install': async ({ req, ip }) => {
            const body = await readBody(req);
            return updateCall(() => updater().request(typeof body.tag === 'string' ? body.tag : '', { by: `admin@${ip}` }));
        },
        'POST /api/v1/updates/cancel': () => updateCall(() => updater().cancel()),
        'POST /api/v1/updates/settings': async ({ req }) => {
            const body = await readBody(req);
            return updateCall(() => updater().setPrefs({ check: body.check, auto: body.auto }));
        },
        'POST /api/v1/cache/purge': async ({ req }) => {
            const body = await readBody(req);
            const host = body.domain === undefined || body.domain === '' ? null : String(body.domain).toLowerCase();
            const prefix = typeof body.prefix === 'string' && body.prefix.startsWith('/') && body.prefix.length <= 512 ? body.prefix : null;
            if (body.prefix !== undefined && body.prefix !== '' && !prefix) throw new HttpError(400, 'cache.prefix', t('errors.cachePrefix'));
            // Only hosts of this workspace; another workspace's host does not exist here.
            if (host && !b.vhosts.get(host)) throw new HttpError(404, 'vhost.notFound', t('errors.domainNotFound'));
            return { success: true, removed: b.cachePurge(host, prefix) };
        },
        // Canary: promote makes it the only primary; abort removes it.
        // Options inside a route that a workspace editor may change. The
        // target, the upstream list and the dasiiATR class are not among them.
        'POST /api/v1/routes/options': async ({ req }) => {
            const body = await readBody(req);
            const current = b.vhosts.get(String(body.domain || '').toLowerCase());
            if (!current) throw new HttpError(404, 'vhost.notFound', t('errors.domainNotFound'));
            if (!body.options || typeof body.options !== 'object' || Array.isArray(body.options)) throw new HttpError(400, 'vhost.options', t('errors.routeOptionsInvalid'));
            const options = { ...current.options };
            for (const k of Object.keys(body.options)) {
                if (!MEMBER_OPTION_KEYS.includes(k)) throw new HttpError(400, 'vhost.options', t('errors.routeOptionsInvalid'));
                if (body.options[k] === null) delete options[k];
                else options[k] = body.options[k];
            }
            const r = b.vhosts.setOptions(body.domain, options);
            if (!r.ok) throw new HttpError(400, 'vhost.options', t('errors.routeOptionsInvalid'));
            b.vhosts.save();
            if (b.onRoutesChanged) b.onRoutesChanged();
            return { success: true, vhosts: b.vhosts.toJSON() };
        },
        'POST /api/v1/routes/canary': async ({ req, canEditUpstreams }) => {
            if (!canEditUpstreams) throw new HttpError(403, 'vhost.upstreams.forbidden', t('errors.upstreamsForbidden'));
            const body = await readBody(req);
            const current = b.vhosts.get(String(body.domain || '').toLowerCase());
            if (!current || !current.options.canary) throw new HttpError(404, 'vhost.canary', t('errors.canaryNotFound'));
            const options = { ...current.options };
            if (body.action === 'promote') {
                const backups = (options.upstreams || []).filter((u) => u.backup);
                options.upstreams = [{ ...options.canary.upstream }, ...backups];
            } else if (body.action !== 'abort') throw new HttpError(400, 'vhost.canary', t('errors.canaryAction'));
            delete options.canary;
            const r = b.vhosts.setOptions(body.domain, options);
            if (!r.ok) throw new HttpError(400, 'vhost.upstreams', t('errors.upstreamsInvalid'));
            b.vhosts.save();
            return { success: true, vhosts: b.vhosts.toJSON() };
        },
        'POST /api/vhosts/add': async ({ req }) => {
            const body = await readBody(req);
            if (!body.domain || body.port === undefined) throw new HttpError(400, 'vhost.required', t('errors.domainRequired'));
            const result = b.setRoute(body.domain, body.port);
            if (!result.ok) {
                if (result.error === 'port') throw new HttpError(400, 'vhost.port', t('errors.portInvalid'));
                // A host name belongs to one workspace.
                if (result.error === 'taken') throw new HttpError(409, 'vhost.taken', t('errors.domainTaken', { domain: String(body.domain).slice(0, 253) }));
                if (result.error === 'quota') throw new HttpError(409, 'workspace.quota', t('errors.workspace_quota'));
                throw new HttpError(400, 'vhost.domain', t('errors.domainInvalid', { domain: String(body.domain) }));
            }
            dnsLook = null;
            // A route saved again keeps its options; a catch-all keeps its wildcard.
            const saved = b.vhosts.get(result.host);
            if (b.onVhostAdded) b.onVhostAdded(result.host, { catchAll: Boolean(saved && saved.options.catchAll === true) });
            return { success: true, vhosts: b.vhosts.toJSON(), ...(result.warning ? { warning: result.warning } : {}) };
        },
        'POST /api/vhosts/delete': async ({ req }) => {
            const body = await readBody(req);
            if (!b.removeRoute(body.domain)) throw new HttpError(404, 'vhost.notFound', t('errors.domainNotFound'));
            dnsLook = null;
            // The normalized host (no port, no trailing dot), as the route was stored.
            if (b.onVhostRemoved) b.onVhostRemoved(normalizeHost(body.domain) || String(body.domain).toLowerCase());
            return { success: true, vhosts: b.vhosts.toJSON() };
        },

        'POST /api/dpsession/key': () => {
            // Rotates the key; the plaintext is returned exactly once.
            const key = b.generateApiKey();
            b.settings.setSecret('dpSessionApiKey', key);
            log.info('[dpSession API] key rotated');
            return { success: true, key };
        },

        // Paged (?page / ?pageSize, ?search): newest first.
        'GET /api/logs': ({ url }) => {
            const paged = pageParams(url, 50);
            if (!paged) return log.recent();
            const q = searchParam(url);
            // The level as the table shows it too ("Hata", not only "error").
            return pageOf(log.recent().reverse().filter((l) => matches(q, [l.message, l.type, t(`ui.levels.${l.type}`), l.time])), paged);
        },
        // Paged (?page / ?pageSize, ?search): the newest 1 MiB of today's
        // file, newest line first. Without paging: the last 80 lines, oldest first.
        'GET /api/access-logs': async ({ url }) => {
            const paged = pageParams(url, 50);
            if (!paged) return (await tail(todayLogFile(), 64 * 1024)).slice(-80);
            const q = searchParam(url);
            return pageOf((await tail(todayLogFile(), ACCESS_LOG_PAGED_BYTES)).reverse().filter((l) => matches(q, [l])), paged);
        },
        'GET /api/sessions': () => b.dpSessions.toObject(),
        'GET /api/sessions/logs': async ({ url }) => {
            const sid = url.searchParams.get('sid') || '';
            if (!/^[0-9a-f-]{36}$/i.test(sid)) return [];
            const marker = `[SESSION: ${sid}]`;
            return (await tail(todayLogFile())).filter((l) => l.includes(marker)).slice(-50);
        },
        'GET /api/sessions/list': ({ url }) => {
            const page = Math.max(1, parseInt(url.searchParams.get('page'), 10) || 1);
            const search = (url.searchParams.get('search') || '').toLowerCase().slice(0, 200);
            const results = [];
            for (const [fingerprint, sid] of b.dpSessions.entries()) {
                if (!search || fingerprint.toLowerCase().includes(search) || sid.includes(search)) {
                    const ip = fingerprint.split('|')[0];
                    results.push({ fingerprint, sid, ip, isBanned: b.lists.isBlacklisted(ip) });
                }
            }
            return {
                items: results.slice((page - 1) * 20, page * 20),
                total: results.length,
                page,
                totalPages: Math.ceil(results.length / 20) || 1,
            };
        },
        'POST /api/sessions/ban': async ({ req }) => {
            const ip = canonicalIp((await readBody(req)).ip);
            if (!ip) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            b.lists.ban(ip);
            return { success: true };
        },
        'POST /api/sessions/unban': async ({ req }) => {
            const ip = canonicalIp((await readBody(req)).ip);
            if (!ip) throw new HttpError(400, 'ip.invalid', t('errors.ipRequired'));
            b.lists.unban(ip);
            return { success: true };
        },
    };

    // ---- rule engine helpers ----
    function rulesView() {
        const set = b.ruleStore.get();
        return {
            version: set.version,
            limits: RULE_LIMITS,
            rules: [...set.rules].sort((a, b) => a.priority - b.priority).map((r) => ({ ...r, hits: b.ruleEngine.hits(r.id) })),
            builtins: b.ruleEngine
                .entries()
                .filter((e) => e.builtin)
                .map((e) => ({ id: e.id, check: e.check, enabled: e.enabled, mode: e.mode, priority: e.priority, locked: Boolean(e.locked), hits: b.ruleEngine.hits(e.id) })),
        };
    }
    // Settings change that switches a built-in pack, or null when it is fixed.
    function builtinPatch(id, body) {
        const on = body.enabled;
        if (id === 'builtin:honeypot' && typeof on === 'boolean') return { honeypotEnabled: on };
        if (id === 'builtin:bots' && typeof on === 'boolean') return { botRulesEnabled: on };
        if (id === 'builtin:waf') {
            if (on === false) return { wafMode: 'off' };
            if (body.mode === 'monitor') return { wafMode: 'monitor' };
            if (body.mode === 'enforce' || on === true) return { wafMode: 'block' };
        }
        return null;
    }
    // The candidate rule set of a test or dry run; the current one when the
    // body has no rules.
    function candidateSet(body) {
        if (body.rules === undefined) return undefined;
        const c = b.ruleStore.validate(body.rules, body.builtinPriority || b.ruleStore.get().builtinPriority);
        return b.ruleEngine.compile(c.rules, c.builtinPriority);
    }
    // Headers of a synthetic request: validated names, bounded sizes.
    function cleanHeaders(raw, host) {
        const pairs = [['host', host]];
        if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
            for (const [k, v] of Object.entries(raw).slice(0, 50)) {
                const name = String(k).toLowerCase();
                if (!/^[!#$%&'*+.^_`|~0-9a-z-]{1,64}$/.test(name) || name === 'host' || ['__proto__', 'constructor', 'prototype'].includes(name)) continue;
                if (typeof v === 'string' && v.length <= 1024) pairs.push([name, v]);
            }
        }
        return Object.assign(Object.create(null), Object.fromEntries(pairs));
    }

    const MAX_SSE = 10;
    const SSE_MAX_AGE_MS = 60 * 60 * 1000;
    const SSE_INTERVAL_MS = b.sseIntervalMs || 3000;
    const sseClients = new Set();

    // Small, frequently refreshed part of the overview (sent over SSE).
    function live(role, url) {
        const m = metricsFor(role, url).snapshot();
        const pv = platformView(role);
        return {
            time: Date.now(),
            metrics: m,
            ...(pv ? { memory: { rss: process.memoryUsage().rss, total: os.totalmem(), free: os.freemem() }, loadAvg: os.loadavg() } : {}),
            sessions: b.dpSessions.size(),
            bans: b.lists.blacklistEntries().length,
            maintenanceMode: Boolean(cfg().maintenanceMode),
            health: b.health ? b.health.snapshot() : {},
            workers: pv && b.workers ? b.workers.status() : null,
            atr: pv && b.atr ? (({ enabled, inFlight, queued, use, counters }) => ({ enabled, inFlight, queued, use, shed: counters.shed + counters.rejectedFull + counters.timedOut }))(b.atr.status()) : null,
            // The attack state is one for the platform; a workspace sees the state, not who set it.
            attack: b.attack ? { state: b.attack.status().state, active: b.attack.active(), override: pv ? b.attack.status().override : null, since: b.attack.status().since } : null,
            recentBlocks: b.decisions.recent({ limit: 10, blockedOnly: true }).map((d) => ({
                id: d.id,
                time: d.time,
                ip: d.ip,
                host: d.host,
                path: d.path,
                reason: d.reason,
                rule: d.rule,
            })),
        };
    }

    function summary(role, url) {
        return {
            version: b.version,
            ...(platformView(role) ? { uptime: Math.floor(process.uptime()), cpus: os.cpus().length } : {}),
            config: configView(role),
            vhosts: b.vhosts.toJSON(),
            whitelist: cfg().ipWhitelist,
            posture: posture(role),
            live: live(role, url),
        };
    }

    // Security posture checks (v3 feature 18). Each check has a stable id;
    // the UI maps ids to Turkish text and guidance.
    function posture(role) {
        // A workspace has its own, smaller list (secrets, 2FA, certificates).
        if (b.posture) return b.posture();
        // The platform checks describe the machine and the platform owner's
        // account: not for the default workspace's extra members.
        if (memberOfDefault(role)) return { score: null, checks: [] };
        const c = cfg();
        const loop = ['127.0.0.1', '::1', 'localhost'].includes(String(c.dashboardHost));
        const nodeMajor = Number(process.versions.node.split('.')[0]);
        const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : null;
        const checks = [
            { id: 'passwordSet', ok: Boolean(c.dashboardPasswordHash), weight: 3 },
            { id: 'twoFactor', ok: Boolean(c.totpSecret), weight: 2 },
            { id: 'dashboardLocal', ok: loop, weight: 2 },
            { id: 'requireCloudflare', ok: c.requireCloudflare !== false, weight: 2 },
            { id: 'secretsSeparate', ok: !b.settings.secretsInConfigFile(), weight: 2 },
            { id: 'wafBlocking', ok: c.wafMode === 'block' || c.wafMode === undefined, weight: 1 },
            { id: 'nonRoot', ok: isRoot === null ? null : !isRoot, weight: 2 },
            { id: 'nodeSupported', ok: nodeMajor >= 22, weight: 1 },
            { id: 'accessLogRetention', ok: !c.enableAccessLogs || c.accessLogRetentionDays > 0, weight: 1 },
        ];
        const scored = checks.filter((x) => x.ok !== null);
        const total = scored.reduce((a, x) => a + x.weight, 0);
        const got = scored.filter((x) => x.ok).reduce((a, x) => a + x.weight, 0);
        return { score: total ? Math.round((got / total) * 100) : 0, checks };
    }

    // Webhook and channel URLs can hold secrets in their path: tokens without
    // admin see only the origin.
    function redactSettings(s) {
        const out = { ...s };
        if (Array.isArray(out.webhooks)) out.webhooks = out.webhooks.map((h) => ({ ...h, url: redactUrl(h.url) }));
        if (out.notifications && Array.isArray(out.notifications.channels)) out.notifications = { ...out.notifications, channels: out.notifications.channels.map((c) => (c.url ? { ...c, url: redactUrl(c.url) } : c)) };
        return out;
    }

    // Bulk ban export and import (ban-transfer-handlers.js).
    Object.assign(routes, createBanTransferHandlers(b));
    return routes;
}

module.exports = { createHandlers, UPSTREAM_KEYS, MEMBER_OPTION_KEYS };
