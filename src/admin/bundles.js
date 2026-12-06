'use strict';

// Bundles: what the admin API handlers of one workspace can reach.
//
// defaultBundle(deps)        the default workspace = the platform owner's
//                            installation, exactly the v3.1 stores
// workspaceBundle(rt, deps)  another workspace: its runtime's stores, plus
//                            narrowed views of the few things that are
//                            shared by nature (cache, certificates, threat
//                            scores, global bans, attack state)
//
// A view answers only for the workspace's own hosts and clients. Nothing in
// a workspace bundle hands out a platform store.

const { t } = require('../i18n');
const { normalizeHost } = require('../config/vhosts');
const { DEFAULT_PRIORITY } = require('../rules/builtin');
const { ValidationError } = require('../config/settings');
const { SECRET_KEYS: WS_SECRET_KEYS, VALIDATORS: WS_VALIDATORS } = require('../workspaces/settings');
const { HttpError } = require('./http');
const { UPSTREAM_KEYS } = require('./handlers');
const { ERROR_PAGE_CODES } = require('../workspaces/runtime');

const BUILTIN_IDS = Object.keys(DEFAULT_PRIORITY);
const PLATFORM_SECRETS = ['cfApiToken', 'discordWebhook', 'telegramBotToken', 'notifyWebhookSecret', 'metricsToken'];

function defaultBundle(deps) {
    const { vhosts, workspaces } = deps;
    return {
        ...deps,
        id: 'default',
        isDefault: true,
        platform: true,
        secretKeys: PLATFORM_SECRETS,
        evaluate: (fake, opts) => deps.pipeline.evaluate(fake, { ...opts, workspace: null }),
        cacheStats: () => deps.microcache.stats(),
        // The default workspace purges its own entries, not another workspace's.
        cachePurge: (host, prefix) => deps.microcache.purge(host, prefix, null),
        setRoute(domain, port) {
            // A host name belongs to one workspace.
            const host = normalizeHost(domain);
            if (host && workspaces && workspaces.list().some((rt) => rt.vhosts.get(host))) return { ok: false, error: 'taken' };
            const r = vhosts.set(domain, port);
            if (!r.ok) return r;
            vhosts.save();
            if (workspaces) workspaces.reindex();
            return r;
        },
        removeRoute(domain) {
            if (!vhosts.remove(domain)) return false;
            vhosts.save();
            return true;
        },
        prometheusText: () => deps.metrics.prometheus(),
        // Health checks run for every workspace's routes; the default
        // workspace's pages show its own (found by test/leak.test.js).
        health: deps.health && {
            ...deps.health,
            snapshot() {
                const all = deps.health.snapshot();
                const out = {};
                for (const host of Object.keys(all)) if (vhosts.get(host)) out[host] = all[host];
                return out;
            },
        },
    };
}

// The route file of a workspace as a config document, and applying one.
// A member's document cannot add or remove a route or move its target.
function workspaceAscode(rt, deps) {
    const targetOf = (v) => JSON.stringify(v && typeof v === 'object' ? [v.port === undefined ? null : String(v.port), ...UPSTREAM_KEYS.map((k) => (v[k] === undefined ? null : v[k]))] : [String(v)]);
    function exportDoc() {
        const s = rt.settings.publicView();
        delete s.secrets;
        delete s.timezone; // shown for convenience; it is a platform setting
        const set = rt.ruleStore.get();
        return { dasiiproxy: 'workspace-config', version: 1, exportedAt: new Date().toISOString(), settings: s, vhosts: rt.vhosts.toJSON(), rules: { rules: set.rules } };
    }
    function validate(doc) {
        const errors = [];
        const clean = {};
        if (!doc || typeof doc !== 'object' || Array.isArray(doc) || doc.dasiiproxy !== 'workspace-config') return { ok: false, errors: [{ path: 'dasiiproxy', code: 'ascode.kind' }], clean };
        if (doc.settings !== undefined) {
            if (!doc.settings || typeof doc.settings !== 'object' || Array.isArray(doc.settings)) errors.push({ path: 'settings', code: 'ascode.settings' });
            else {
                const out = new Map();
                for (const k of Object.keys(doc.settings)) {
                    if (k === 'secrets') continue;
                    if (!Object.prototype.hasOwnProperty.call(WS_VALIDATORS, k)) {
                        errors.push({ path: `settings.${String(k).slice(0, 60)}`, code: 'ascode.setting.unknown' });
                        continue;
                    }
                    try {
                        out.set(k, WS_VALIDATORS[k](k, doc.settings[k]));
                    } catch (e) {
                        errors.push({ path: `settings.${e instanceof ValidationError ? e.field : k}`, code: 'ascode.setting.invalid' });
                    }
                }
                clean.settings = Object.fromEntries(out);
            }
        }
        if (doc.vhosts !== undefined) {
            if (!doc.vhosts || typeof doc.vhosts !== 'object' || Array.isArray(doc.vhosts)) errors.push({ path: 'vhosts', code: 'ascode.vhosts' });
            else clean.vhosts = doc.vhosts;
        }
        if (doc.rules !== undefined) {
            try {
                clean.rules = rt.ruleStore.validate((doc.rules && doc.rules.rules) || [], {});
            } catch (e) {
                errors.push({ path: `rules.${e.path || ''}`, code: e.code || 'ascode.rules' });
            }
        }
        return { ok: errors.length === 0, errors, clean };
    }
    // platform: the actor is the platform owner (or the hidden flag is on).
    function apply(clean, { platform, dryRun, author }) {
        const changes = [];
        if (clean.vhosts) {
            const current = rt.vhosts.toJSON();
            const wanted = clean.vhosts;
            for (const host of Object.keys(wanted)) {
                if (!Object.prototype.hasOwnProperty.call(current, host)) {
                    if (!platform) throw new HttpError(403, 'ascode.routes.forbidden', t('errors.ascode_routesForbidden'));
                    changes.push({ kind: 'route.add', host });
                } else if (JSON.stringify(current[host]) !== JSON.stringify(wanted[host])) {
                    if (!platform && targetOf(current[host]) !== targetOf(wanted[host])) throw new HttpError(403, 'ascode.routes.forbidden', t('errors.ascode_routesForbidden'));
                    changes.push({ kind: 'route.change', host });
                }
            }
            for (const host of Object.keys(current)) {
                if (Object.prototype.hasOwnProperty.call(wanted, host)) continue;
                if (!platform) throw new HttpError(403, 'ascode.routes.forbidden', t('errors.ascode_routesForbidden'));
                changes.push({ kind: 'route.remove', host });
            }
        }
        if (clean.settings) for (const k of Object.keys(clean.settings)) if (JSON.stringify(clean.settings[k]) !== JSON.stringify(rt.settings.publicView()[k])) changes.push({ kind: 'setting', key: k });
        if (clean.rules) changes.push({ kind: 'rules', count: clean.rules.rules.length });
        if (dryRun) return { ok: true, dryRun: true, changes };
        if (clean.vhosts) {
            const wanted = clean.vhosts;
            for (const host of Object.keys(rt.vhosts.toJSON())) if (!Object.prototype.hasOwnProperty.call(wanted, host)) deps.workspaces.removeRoute(rt, host);
            for (const [host, v] of Object.entries(wanted)) {
                const { port, ...options } = v && typeof v === 'object' ? v : { port: v };
                const r = deps.workspaces.setRoute(rt, host, port === undefined && options.upstreams ? options.upstreams.find((u) => !u.backup).port || 0 : port, options);
                if (!r.ok) throw new HttpError(r.error === 'taken' ? 409 : 400, `vhost.${r.error}`, t(r.error === 'taken' ? 'errors.domainTaken' : 'errors.domainInvalid', { domain: host.slice(0, 253) }));
            }
            if (deps.reloadVhosts) deps.reloadVhosts();
        }
        if (clean.settings && Object.keys(clean.settings).length) rt.settings.update(clean.settings);
        if (clean.rules) rt.ruleStore.replace({ rules: clean.rules.rules, builtinPriority: {} }, author);
        return { ok: true, changes };
    }
    return { exportDoc, validate, apply };
}

function workspaceBundle(rt, deps) {
    const owns = (host) => Boolean(rt.vhosts.get(host));
    // A certificate belongs to the workspace when every name on it does.
    const ownsCert = (c) => Array.isArray(c.names) && c.names.length > 0 && c.names.every((n) => owns(String(n).toLowerCase()));

    const globalBans = () => deps.lists.blacklistEntries().map((e) => ({ target: e.target, expiresAt: e.expiresAt, global: true }));

    return {
        id: rt.id,
        isDefault: false,
        platform: false,
        version: deps.version,
        sseIntervalMs: deps.sseIntervalMs,
        secretKeys: WS_SECRET_KEYS,
        settings: rt.settings,
        vhosts: rt.vhosts,
        dpSessions: rt.sessions,
        metrics: rt.metrics,
        decisions: rt.decisions,
        logsDir: rt.logsDir(),
        audit: rt.audit,
        tokens: rt.tokens,
        notifier: rt.notifier,
        banSync: rt.banSync,
        cloudflare: rt.cloudflare,
        cloudflareFor: rt.cloudflareFor,
        balancer: deps.balancer,
        ruleEngine: rt.ruleEngine,
        recentSamples: rt.recentSamples,
        webhooks: rt.webhooks || null,
        // The order sent by the page has no built-in packs (they are the
        // platform's); the store wants every id.
        ruleStore: { ...rt.ruleStore, reorder: (order, author) => rt.ruleStore.reorder(Array.isArray(order) ? [...order, ...BUILTIN_IDS.filter((id) => !order.includes(id))] : order, author) },
        lists: {
            isWhitelisted: (ip) => rt.isWhitelisted(ip),
            isBlacklisted: (ip) => rt.bans.isBanned(ip) || deps.lists.isBlacklisted(ip),
            // Global bans are shown read-only: target and expiry, nothing else.
            blacklistEntries: () => [...rt.bans.list(), ...globalBans()],
            blacklistArray: () => [...rt.bans.list().map((e) => e.target), ...globalBans().map((e) => e.target)],
            ban(ip, opts) {
                const before = rt.bans.get(ip);
                const entry = rt.bans.ban(ip, opts);
                return Boolean(entry) && entry !== before;
            },
            unban: (ip) => rt.bans.remove(ip),
            // Import and export reach this workspace's own bans only; the
            // platform's global bans are neither exported nor replaced here.
            ownBans: () => rt.bans.list(),
            importBans: (entries, opts) => rt.bans.importEntries(entries, opts),
        },
        evaluate: (fake, opts) => deps.pipeline.evaluate(fake, { ...opts, workspace: rt }),
        cacheStats: () => deps.microcache.statsFor(rt.id),
        cachePurge: (host, prefix) => deps.microcache.purge(host, prefix, rt.id),
        setRoute(domain, port) {
            const r = deps.workspaces.setRoute(rt, domain, port);
            if (r.ok && deps.reloadVhosts) deps.reloadVhosts();
            // Advisory only: a port outside the workspace's list, or one that
            // another workspace's route already uses.
            if (r.ok && deps.portWarning) {
                const warning = deps.portWarning(rt, r.host);
                if (warning) r.warning = warning;
            }
            return r;
        },
        removeRoute(domain) {
            const ok = deps.workspaces.removeRoute(rt, domain);
            if (ok && deps.reloadVhosts) deps.reloadVhosts();
            return ok;
        },
        onRoutesChanged: () => deps.reloadVhosts && deps.reloadVhosts(),
        onVhostAdded: (host, opts) => rt.cloudflareFor(host).ensureRecords(host, opts),
        onVhostRemoved: (host) => rt.cloudflareFor(host).deleteRecords(host),
        // Attack mode is one state for the platform; a workspace may read it.
        attack: { status: () => ({ state: deps.attack.status().state, since: deps.attack.status().since, enabled: deps.attack.status().enabled }), active: () => deps.attack.active() },
        health: {
            snapshot() {
                const all = deps.health ? deps.health.snapshot() : {};
                const out = {};
                for (const host of Object.keys(all)) if (owns(host)) out[host] = all[host];
                return out;
            },
        },
        // Scores are computed for the platform; a workspace gets an answer
        // only for clients that sent requests to it.
        threatScore: {
            explain(ip, sid) {
                if (!rt.hasSeen(ip)) throw new HttpError(404, 'score.notFound', t('errors.scoreNotFound'));
                void sid; // session ids are per workspace; the score here is the client's
                return deps.threatScore.explain(ip);
            },
            buckets: () => null,
            top: (n) => deps.threatScore.top(2000).filter((e) => rt.hasSeenKey(e.client)).slice(0, n),
        },
        tls: {
            status() {
                const s = deps.tls.status();
                return { https: { enabled: s.https.enabled, listening: s.https.listening }, certs: s.certs.filter(ownsCert), originPullCa: null, acme: null };
            },
            reload: () => deps.tls.reload(),
            store: {
                put(name, cert, key) {
                    const { inspect } = require('../tls/certs');
                    const checked = inspect(cert, key);
                    if (checked.error) throw Object.assign(new Error(checked.error), { code: checked.error });
                    if (!ownsCert(checked.info)) throw Object.assign(new Error('certs.foreign'), { code: 'certs.foreign' });
                    // A name already used by a certificate that is not this workspace's cannot be replaced.
                    const existing = deps.tls.store.list().find((c) => c.name === name);
                    if (existing && !ownsCert(existing)) throw Object.assign(new Error('certs.foreign'), { code: 'certs.foreign' });
                    return deps.tls.store.put(name, cert, key);
                },
                remove(name) {
                    const existing = deps.tls.store.list().find((c) => c.name === name);
                    if (!existing || !ownsCert(existing)) return false;
                    return deps.tls.store.remove(name);
                },
            },
        },
        ascode: workspaceAscode(rt, deps),
        errorPages: { codes: () => rt.errorPageCodes().sort((a, c) => a - c), set: (code, html) => rt.setErrorPage(code, html), allowed: ERROR_PAGE_CODES },

        // Workspace security score: what the workspace itself controls.
        posture() {
            const view = rt.settings.publicView();
            const certs = deps.tls.status().certs.filter(ownsCert);
            const members = deps.registry.membersOf(rt.id).map((m) => deps.registry.getUser(m.userId)).filter(Boolean);
            const checks = [
                { id: 'wsMembersTwoFactor', ok: members.length ? members.every((u) => u.twoFactor) : null, weight: 2 },
                { id: 'wsCertificatesValid', ok: certs.length ? certs.every((c) => !c.expired && c.daysLeft >= 14) : null, weight: 2 },
                { id: 'wsCloudflareToken', ok: view.enableCloudflare ? view.secrets.cfApiToken.set : null, weight: 1 },
                { id: 'wsRateLimit', ok: view.rateLimit.limit <= 600, weight: 1 },
                { id: 'wsAccessLogs', ok: view.enableAccessLogs === true, weight: 1 },
            ];
            const scored = checks.filter((x) => x.ok !== null);
            const total = scored.reduce((a, x) => a + x.weight, 0);
            const got = scored.filter((x) => x.ok).reduce((a, x) => a + x.weight, 0);
            return { score: total ? Math.round((got / total) * 100) : 100, checks };
        },
        prometheusText() {
            const m = rt.metrics.snapshot();
            const c = deps.microcache.statsFor(rt.id);
            const rows = [
                ['dasii_workspace_requests_total', 'counter', m.totals.requests],
                ['dasii_workspace_blocked_total', 'counter', m.totals.blocked],
                ['dasii_workspace_proxied_total', 'counter', m.totals.proxied],
                ['dasii_workspace_errors_total', 'counter', m.totals.errors],
                ['dasii_workspace_in_flight', 'gauge', rt.inFlight()],
                ['dasii_workspace_sessions', 'gauge', rt.sessions.size()],
                ['dasii_workspace_bans', 'gauge', rt.bans.list().length],
                ['dasii_workspace_cache_hits_total', 'counter', c.hits + c.stale],
                ['dasii_workspace_cache_misses_total', 'counter', c.misses],
                ['dasii_workspace_cache_bytes', 'gauge', c.bytes],
            ];
            return rows.map(([name, type, value]) => `# TYPE ${name} ${type}\n${name} ${value || 0}`).join('\n') + '\n';
        },
    };
}

module.exports = { defaultBundle, workspaceBundle, PLATFORM_SECRETS };
