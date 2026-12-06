'use strict';

// Configuration store.
// - config.json holds non-secret settings (safe to show and back up).
// - secrets.json (mode 0600) holds secrets; environment variables override
//   it and are never written back.
// - The admin API can only write allow-listed keys, each validated.
// - Secrets are never returned by the API, only { set, source }.

const fs = require('fs');
const path = require('path');
const net = require('net');
const { writeJsonAtomic } = require('../util/atomic-write');
const { canonicalIp, parseCidr } = require('../security/ip');
const { normalizeHost } = require('./vhosts');
const { normalizeTarget } = require('../security/bans');
const { CATEGORIES: BOT_CATEGORIES } = require('../security/bots');
const { LOCALES, setLocale } = require('../i18n');

const SECRET_KEYS = ['dashboardPasswordHash', 'totpSecret', 'dpSessionApiKey', 'cfApiToken', 'discordWebhook', 'metricsToken', 'telegramBotToken', 'notifyWebhookSecret', 'platformSecret'];
const LEGACY_SECRET_KEYS = ['dashboardPassword']; // v2 stored the password in plaintext

const ENV_SECRETS = {
    dpSessionApiKey: 'DASIIPROXY_DPSESSION_API_KEY',
    cfApiToken: 'DASIIPROXY_CF_API_TOKEN',
    discordWebhook: 'DASIIPROXY_DISCORD_WEBHOOK',
    telegramBotToken: 'DASIIPROXY_TELEGRAM_BOT_TOKEN',
    notifyWebhookSecret: 'DASIIPROXY_NOTIFY_WEBHOOK_SECRET',
    metricsToken: 'DASIIPROXY_METRICS_TOKEN',
};

const DEFAULTS = {
    hotDomainDetect: true,
    enableAccessLogs: true,
    accessLogRetentionDays: 14,
    rateLimit: { limit: 120, window: 60000 },
    rateLimitBanMultiplier: 5,
    enableDpSessionApi: false,
    dpSessionApiDomain: '',
    blockAIBots: false,
    preferDefaultStaticPages: true,
    maintenanceMode: false,
    wafMode: 'block',
    honeypotEnabled: true,
    honeypotBanMinutes: 60,
    botPolicy: {}, // per category 'allow' | 'block'; unset AI categories follow blockAIBots
    verifySearchBots: true,
    botRulesEnabled: true,
    blockedCountries: [],
    ipWhitelist: [],
    serverPublicIp: '',
    serverPublicIpv6: '',
    enableCloudflare: false,
    cfZoneId: '',
    requireCloudflare: true,
    trustedProxies: [],
    cloudflareTunnelProxies: [],
    cloudflareIpRefresh: true,
    dashboardHost: '127.0.0.1',
    dashboardPort: 8081,
    dashboardCookieSecure: 'auto',
    allowedMethods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    minUserAgentLength: 5,
    maxBodyBytes: 100 * 1024 * 1024,
    maxWebSocketsPerIp: 50,
    metricsAllowLoopback: true,
    timezone: 'Europe/Istanbul',
    language: 'tr', // dashboard, CLI, notifications and API errors: locales/<language>.json
    threatScore: { enabled: false },
    attackMode: { enabled: false },
    compression: { enabled: false },
    atr: { enabled: false },
    workers: 1, // read at startup (server.js); a change needs a restart
    storage: 'json',
    https: { enabled: false },
    cloudflareBanSync: { enabled: false, mode: 'dry-run' },
    plugins: { enabled: false, list: [] },
    statusPage: { enabled: false },
    webhooks: [],
    acme: { enabled: false },
    microcacheMaxEntries: 10000,
    microcacheMaxMB: 64,
    // Multi-user mode (workspaces); off by default. See docs/workspaces.md.
    multiUser: { enabled: false, forcePasswordChange: true, notifyAdminAccess: true, globalRateLimit: { limit: 6000, window: 60000 } },
    workspaces: { usersMayEditUpstreams: false },
};

// ---- validators: return the cleaned value or throw a field error ----
class ValidationError extends Error {
    constructor(field) {
        super(`invalid value for ${field}`);
        this.field = field;
    }
}

const bool = (field, v) => {
    if (typeof v !== 'boolean') throw new ValidationError(field);
    return v;
};
const int = (min, max) => (field, v) => {
    if (!Number.isInteger(v) || v < min || v > max) throw new ValidationError(field);
    return v;
};
const oneOf = (values) => (field, v) => {
    if (!values.includes(v)) throw new ValidationError(field);
    return v;
};
const pattern = (re) => (field, v) => {
    if (typeof v !== 'string') throw new ValidationError(field);
    const s = v.trim();
    if (s !== '' && !re.test(s)) throw new ValidationError(field);
    return s;
};
const hostOrEmpty = (field, v) => {
    if (typeof v !== 'string') throw new ValidationError(field);
    if (v.trim() === '') return '';
    const h = normalizeHost(v);
    if (!h) throw new ValidationError(field);
    return h;
};
const ipv4OrEmpty = (field, v) => {
    if (typeof v !== 'string') throw new ValidationError(field);
    if (v.trim() === '') return '';
    const ip = canonicalIp(v);
    if (!ip || net.isIP(ip) !== 4) throw new ValidationError(field);
    return ip;
};
const list = (itemFn, max = 10000) => (field, v) => {
    if (!Array.isArray(v) || v.length > max) throw new ValidationError(field);
    return Array.from(new Set(v.map((item) => itemFn(field, item))));
};
const ipItem = (field, v) => {
    const ip = canonicalIp(v);
    if (!ip) throw new ValidationError(field);
    return ip;
};
const cidrItem = (field, v) => {
    const c = parseCidr(v);
    if (!c) throw new ValidationError(field);
    return `${c.ip}/${c.prefix}`;
};
// Whitelist entry: a single IP or a CIDR range ("10.0.0.0/8").
const ipOrCidrItem = (field, v) => {
    const target = normalizeTarget(v);
    if (!target) throw new ValidationError(field);
    return target;
};
const rateLimitObj = (field, v) => {
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
    const keys = Object.keys(v);
    if (keys.some((k) => k !== 'limit' && k !== 'window')) throw new ValidationError(field);
    return {
        limit: int(1, 1000000)(`${field}.limit`, v.limit),
        window: int(1000, 3600000)(`${field}.window`, v.window),
    };
};
// Discord webhook: https only, discord.com/discordapp.com, /api/webhooks/ path.
const discordWebhook = (field, v) => {
    if (typeof v !== 'string') throw new ValidationError(field);
    const s = v.trim();
    if (s === '') return '';
    let u;
    try {
        u = new URL(s);
    } catch {
        throw new ValidationError(field);
    }
    const hostOk = ['discord.com', 'discordapp.com', 'canary.discord.com', 'ptb.discord.com'].includes(u.hostname);
    if (u.protocol !== 'https:' || !hostOk || u.port || u.username || !u.pathname.startsWith('/api/webhooks/')) {
        throw new ValidationError(field);
    }
    return u.toString();
};

// threatScore: { enabled, halfLifeMinutes, maxScore, signalCap, spikePer10s,
//   weights: { signal: 0-100 }, policy: { enabled, warn, rateLimit, rateLimitPerMinute, ban } }
const SCORE_SIGNALS = ['honeypot', 'wafBlock', 'wafMonitor', 'fakeCrawler', 'ruleBlock', 'rateLimited', 'rateSpike', 'banMatch', 'uaAnomaly', 'missingHeaders', 'error4xx', 'error5xx'];
const threatScoreObj = (field, v) => {
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
    const out = {};
    const num = (k, min, max, isInt) => {
        if (v[k] === undefined) return;
        const x = v[k];
        if (typeof x !== 'number' || !Number.isFinite(x) || x < min || x > max || (isInt && !Number.isInteger(x))) throw new ValidationError(`${field}.${k}`);
        out[k] = x;
    };
    for (const k of Object.keys(v)) if (!['enabled', 'halfLifeMinutes', 'maxScore', 'signalCap', 'spikePer10s', 'weights', 'policy'].includes(k)) throw new ValidationError(`${field}.${k}`);
    if (v.enabled !== undefined) out.enabled = bool(`${field}.enabled`, v.enabled);
    num('halfLifeMinutes', 1, 1440, true);
    num('maxScore', 10, 1000, true);
    num('signalCap', 1, 1000, true);
    num('spikePer10s', 1, 100000, true);
    if (v.weights !== undefined) {
        if (!v.weights || typeof v.weights !== 'object' || Array.isArray(v.weights)) throw new ValidationError(`${field}.weights`);
        out.weights = {};
        for (const k of Object.keys(v.weights)) if (!SCORE_SIGNALS.includes(k)) throw new ValidationError(`${field}.weights`);
        for (const k of SCORE_SIGNALS) {
            if (v.weights[k] === undefined) continue;
            const x = v.weights[k];
            if (typeof x !== 'number' || !Number.isFinite(x) || x < 0 || x > 100) throw new ValidationError(`${field}.weights.${k}`);
            out.weights[k] = x;
        }
    }
    if (v.policy !== undefined) {
        const p = v.policy;
        if (!p || typeof p !== 'object' || Array.isArray(p)) throw new ValidationError(`${field}.policy`);
        out.policy = {};
        for (const k of Object.keys(p)) if (!['enabled', 'warn', 'rateLimit', 'rateLimitPerMinute', 'ban'].includes(k)) throw new ValidationError(`${field}.policy`);
        if (p.enabled !== undefined) out.policy.enabled = bool(`${field}.policy.enabled`, p.enabled);
        for (const k of ['warn', 'rateLimit', 'ban', 'rateLimitPerMinute']) {
            if (p[k] === undefined) continue;
            if (!Number.isInteger(p[k]) || p[k] < 1 || p[k] > 100000) throw new ValidationError(`${field}.policy.${k}`);
            out.policy[k] = p[k];
        }
        const w = out.policy.warn;
        const r = out.policy.rateLimit;
        const b = out.policy.ban;
        if (w !== undefined && r !== undefined && b !== undefined && !(w <= r && r <= b)) throw new ValidationError(`${field}.policy`);
    }
    return out;
};

// attackMode: { enabled, sampleSeconds, minStateSeconds, calmSeconds,
//   hotSamplesToElevate, hotSamplesToAttack, baselineHalfLifeMinutes,
//   thresholds: {...}, effects: {...} }
const ATTACK_NUMBERS = { sampleSeconds: [1, 60], minStateSeconds: [5, 3600], calmSeconds: [10, 86400], hotSamplesToElevate: [1, 100], hotSamplesToAttack: [1, 100], baselineHalfLifeMinutes: [1, 1440] };
const ATTACK_THRESHOLDS = { rpsFactor: [1, 1000], rpsMin: [1, 1e7], uniqueIpFactor: [1, 1000], uniqueIpMin: [1, 1e7], newSessionFactor: [1, 1000], newSessionMin: [1, 1e7], blockRatio: [0.01, 1], upstream5xxRatio: [0.01, 1], eventLoopDelayMs: [10, 60000] };
const ATTACK_EFFECTS_BOOL = ['strictBots', 'shortKeepAlive', 'dropBanned', 'cloudflareUnderAttack'];
const ATTACK_EFFECTS_NUM = { rateLimitFactor: [0.05, 1], scoreThresholdFactor: [0.05, 1] };
const attackModeObj = (field, v) => {
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
    const out = {};
    const numIn = (obj, k, [min, max], path) => {
        const x = obj[k];
        if (typeof x !== 'number' || !Number.isFinite(x) || x < min || x > max) throw new ValidationError(path);
        return x;
    };
    for (const k of Object.keys(v)) {
        if (k === 'enabled') out.enabled = bool(`${field}.enabled`, v.enabled);
        else if (Object.prototype.hasOwnProperty.call(ATTACK_NUMBERS, k)) out[k] = numIn(v, k, ATTACK_NUMBERS[k], `${field}.${k}`);
        else if (k === 'thresholds' || k === 'effects') {
            const src = v[k];
            if (!src || typeof src !== 'object' || Array.isArray(src)) throw new ValidationError(`${field}.${k}`);
            const o = {};
            for (const kk of Object.keys(src)) {
                if (k === 'thresholds' && Object.prototype.hasOwnProperty.call(ATTACK_THRESHOLDS, kk)) o[kk] = numIn(src, kk, ATTACK_THRESHOLDS[kk], `${field}.${k}.${kk}`);
                else if (k === 'effects' && ATTACK_EFFECTS_BOOL.includes(kk)) o[kk] = bool(`${field}.${k}.${kk}`, src[kk]);
                else if (k === 'effects' && Object.prototype.hasOwnProperty.call(ATTACK_EFFECTS_NUM, kk)) o[kk] = numIn(src, kk, ATTACK_EFFECTS_NUM[kk], `${field}.${k}.${kk}`);
                else throw new ValidationError(`${field}.${k}.${kk}`);
            }
            out[k] = o;
        } else throw new ValidationError(`${field}.${k}`);
    }
    return out;
};

// Keys the admin API may change. Anything else is rejected.
const WRITABLE = {
    hotDomainDetect: bool,
    enableAccessLogs: bool,
    accessLogRetentionDays: int(0, 3650),
    rateLimit: rateLimitObj,
    enableDpSessionApi: bool,
    dpSessionApiDomain: hostOrEmpty,
    blockAIBots: bool,
    preferDefaultStaticPages: bool,
    maintenanceMode: bool,
    wafMode: oneOf(['block', 'monitor', 'off']),
    honeypotEnabled: bool,
    honeypotBanMinutes: int(0, 7 * 24 * 60),
    honeypotPaths: list((field, v) => {
        if (typeof v !== 'string' || !/^\/[!-~]{0,200}$/.test(v)) throw new ValidationError(field);
        return v;
    }, 200),
    botPolicy: (field, v) => {
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
        const out = {};
        for (const [k, p] of Object.entries(v)) {
            if (!BOT_CATEGORIES.includes(k) || (p !== 'allow' && p !== 'block')) throw new ValidationError(`${field}.${k}`);
            out[k] = p;
        }
        return out;
    },
    verifySearchBots: bool,
    botRulesEnabled: bool,
    blockedCountries: list((field, v) => {
        if (typeof v !== 'string' || !/^[A-Za-z0-9]{2}$/.test(v)) throw new ValidationError(field);
        return v.toUpperCase();
    }, 250),
    ipWhitelist: list(ipOrCidrItem),
    rateLimitBanMultiplier: int(0, 1000),
    serverPublicIp: ipv4OrEmpty,
    serverPublicIpv6: (field, v) => {
        if (typeof v !== 'string') throw new ValidationError(field);
        if (v.trim() === '') return '';
        const ip = canonicalIp(v);
        if (!ip || !ip.includes(':')) throw new ValidationError(field);
        return ip;
    },
    enableCloudflare: bool,
    cfZoneId: pattern(/^[a-f0-9]{32}$/),
    requireCloudflare: bool,
    trustedProxies: list(cidrItem, 1000),
    cloudflareTunnelProxies: list(cidrItem, 1000),
    cloudflareIpRefresh: bool,
    allowedMethods: list((field, v) => {
        if (typeof v !== 'string' || !/^[A-Z]{3,10}$/.test(v)) throw new ValidationError(field);
        return v;
    }, 20),
    minUserAgentLength: int(0, 64),
    maxBodyBytes: int(0, 10 * 1024 ** 3),
    maxWebSocketsPerIp: int(1, 100000),
    // secrets writable from the UI (the dpsession key only via rotation)
    cfApiToken: pattern(/^[A-Za-z0-9_-]{20,200}$/),
    metricsToken: pattern(/^[A-Za-z0-9_-]{32,200}$/),
    threatScore: threatScoreObj,
    attackMode: attackModeObj,
    microcacheMaxEntries: int(100, 1000000),
    workers: int(1, 64),
    multiUser: (field, v) => {
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
        const out = { ...DEFAULTS.multiUser };
        for (const k of Object.keys(v)) {
            if (k === 'enabled' || k === 'forcePasswordChange' || k === 'notifyAdminAccess') out[k] = bool(`${field}.${k}`, v[k]);
            else if (k === 'globalRateLimit') out[k] = rateLimitObj(`${field}.${k}`, v[k]);
            else throw new ValidationError(`${field}.${String(k).slice(0, 40)}`);
        }
        return out;
    },
    workspaces: (field, v) => {
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
        const out = { ...DEFAULTS.workspaces };
        for (const k of Object.keys(v)) {
            if (k === 'usersMayEditUpstreams') out[k] = bool(`${field}.${k}`, v[k]);
            else throw new ValidationError(`${field}.${String(k).slice(0, 40)}`);
        }
        return out;
    },
    // Storage backend for sessions and statistics (read at startup).
    storage: (field, v) => {
        if (v !== 'json' && v !== 'sqlite') throw new ValidationError(field);
        return v;
    },
    // HTTPS listener (src/tls/manager.js); read at startup except certificates
    // and expiryAlertDays (src/tls/expiry.js).
    https: (field, v) => {
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
        const out = {};
        for (const k of Object.keys(v)) {
            const x = v[k];
            if (k === 'enabled' || k === 'originPull') out[k] = bool(`${field}.${k}`, x);
            else if (k === 'port') {
                if (!Number.isInteger(x) || x < 1 || x > 65535) throw new ValidationError(`${field}.port`);
                out.port = x;
            } else if (k === 'host') {
                if (typeof x !== 'string' || !net.isIP(x)) throw new ValidationError(`${field}.host`);
                out.host = x;
            } else if (k === 'minVersion') {
                if (x !== 'TLSv1.2' && x !== 'TLSv1.3') throw new ValidationError(`${field}.minVersion`);
                out.minVersion = x;
            } else if (k === 'defaultCert') {
                if (typeof x !== 'string' || (x !== '' && !/^[a-z0-9_][a-z0-9_.-]{0,250}$/.test(x))) throw new ValidationError(`${field}.defaultCert`);
                out.defaultCert = x;
            } else if (k === 'expiryAlertDays') {
                // Certificate expiry alert thresholds (days left); [] turns them off.
                if (!Array.isArray(x) || x.length > 10 || !x.every((d) => Number.isInteger(d) && d >= 1 && d <= 365)) throw new ValidationError(`${field}.expiryAlertDays`);
                out.expiryAlertDays = [...new Set(x)].sort((a, b) => b - a);
            } else throw new ValidationError(`${field}.${k}`);
        }
        return out;
    },
    acme: (field, v) => {
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
        const out = {};
        for (const k of Object.keys(v)) {
            const x = v[k];
            if (k === 'enabled') out.enabled = bool(`${field}.enabled`, x);
            else if (k === 'directoryUrl') {
                let u;
                try {
                    u = new URL(String(x));
                } catch {
                    throw new ValidationError(`${field}.directoryUrl`);
                }
                if (u.protocol !== 'https:' || u.username || u.password) throw new ValidationError(`${field}.directoryUrl`);
                out.directoryUrl = u.toString();
            } else if (k === 'email') {
                if (typeof x !== 'string' || (x !== '' && !/^[^\s@]{1,64}@[^\s@]{1,190}\.[a-z]{2,}$/i.test(x))) throw new ValidationError(`${field}.email`);
                out.email = x;
            } else if (k === 'domains') {
                if (!Array.isArray(x) || x.length > 50 || !x.every((d) => typeof d === 'string' && /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d))) throw new ValidationError(`${field}.domains`);
                // HTTP-01 cannot prove wildcard names.
                if (x.some((d) => d.startsWith('*.'))) throw new ValidationError(`${field}.domains`);
                out.domains = [...new Set(x)];
            } else if (k === 'renewDays') {
                if (!Number.isInteger(x) || x < 1 || x > 60) throw new ValidationError(`${field}.renewDays`);
                out.renewDays = x;
            } else throw new ValidationError(`${field}.${k}`);
        }
        return out;
    },
    atr: (field, v) => {
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
        const lim = { capacity: [1, 1000000], reservedCritical: [0, 1000000], queueSize: [0, 1000000], maxWaitMs: [0, 60000], retryAfterSeconds: [1, 3600], eventLoopShedMs: [10, 60000] };
        const ratio = ['shedLowAt', 'shedNormalAt'];
        const out = {};
        for (const k of Object.keys(v)) {
            if (k === 'enabled') out.enabled = bool(`${field}.enabled`, v.enabled);
            else if (Object.prototype.hasOwnProperty.call(lim, k)) {
                if (!Number.isInteger(v[k]) || v[k] < lim[k][0] || v[k] > lim[k][1]) throw new ValidationError(`${field}.${k}`);
                out[k] = v[k];
            } else if (ratio.includes(k)) {
                if (typeof v[k] !== 'number' || !(v[k] > 0 && v[k] <= 1)) throw new ValidationError(`${field}.${k}`);
                out[k] = v[k];
            } else throw new ValidationError(`${field}.${k}`);
        }
        if (out.capacity !== undefined && out.reservedCritical !== undefined && out.reservedCritical >= out.capacity) throw new ValidationError(`${field}.reservedCritical`);
        return out;
    },
    microcacheMaxMB: int(1, 4096),
    compression: (field, v) => {
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
        const out = {};
        const lim = { minBytes: [0, 10 * 1024 * 1024], gzipLevel: [1, 9], brotliQuality: [1, 11], maxEventLoopDelayMs: [10, 10000] };
        for (const k of Object.keys(v)) {
            if (k === 'enabled') out.enabled = bool(`${field}.enabled`, v.enabled);
            else if (Object.prototype.hasOwnProperty.call(lim, k)) {
                if (!Number.isInteger(v[k]) || v[k] < lim[k][0] || v[k] > lim[k][1]) throw new ValidationError(`${field}.${k}`);
                out[k] = v[k];
            } else throw new ValidationError(`${field}.${k}`);
        }
        return out;
    },
    language: oneOf(LOCALES),
    timezone: (field, v) => {
        if (typeof v !== 'string' || v.length > 64) throw new ValidationError(field);
        try {
            new Intl.DateTimeFormat('tr-TR', { timeZone: v });
        } catch {
            throw new ValidationError(field);
        }
        return v;
    },
    discordWebhook,
    telegramBotToken: (field, v) => {
        if (typeof v !== 'string' || (v !== '' && !/^\d{3,20}:[A-Za-z0-9_-]{20,100}$/.test(v.trim()))) throw new ValidationError(field);
        return v.trim();
    },
    notifyWebhookSecret: (field, v) => {
        if (typeof v !== 'string' || (v !== '' && (v.length < 16 || v.length > 256))) throw new ValidationError(field);
        return v;
    },
    cloudflareBanSync: (field, v) => {
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
        const lim = { minMinutes: [0, 525600], maxRules: [1, 10000], intervalMinutes: [1, 1440] };
        const out = {};
        for (const k of Object.keys(v)) {
            if (k === 'enabled') out.enabled = bool(`${field}.enabled`, v.enabled);
            else if (k === 'mode') {
                if (v.mode !== 'dry-run' && v.mode !== 'apply') throw new ValidationError(`${field}.mode`);
                out.mode = v.mode;
            } else if (Object.prototype.hasOwnProperty.call(lim, k)) {
                if (!Number.isInteger(v[k]) || v[k] < lim[k][0] || v[k] > lim[k][1]) throw new ValidationError(`${field}.${k}`);
                out[k] = v[k];
            } else throw new ValidationError(`${field}.${k}`);
        }
        return out;
    },
    // Public status page served by the proxy on its own host name.
    statusPage: (field, v) => {
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
        const { normalizeHost } = require('./vhosts');
        const out = {};
        for (const k of Object.keys(v)) {
            const x = v[k];
            if (k === 'enabled' || k === 'showUptime') out[k] = bool(`${field}.${k}`, x);
            else if (k === 'host') {
                if (typeof x !== 'string' || (x !== '' && normalizeHost(x) !== x.toLowerCase())) throw new ValidationError(`${field}.host`);
                out.host = x.toLowerCase();
            } else if (k === 'title') {
                if (typeof x !== 'string' || x.length > 80) throw new ValidationError(`${field}.title`);
                out.title = x;
            } else if (k === 'routes') {
                if (!Array.isArray(x) || x.length > 50) throw new ValidationError(`${field}.routes`);
                out.routes = x.map((r, i) => {
                    const d = typeof r === 'string' ? r : r && r.domain;
                    const label = typeof r === 'object' && r ? r.label : undefined;
                    if (typeof d !== 'string' || !normalizeHost(d)) throw new ValidationError(`${field}.routes.${i}`);
                    if (label !== undefined && (typeof label !== 'string' || !label.trim() || label.length > 60)) throw new ValidationError(`${field}.routes.${i}.label`);
                    return label === undefined ? normalizeHost(d) : { domain: normalizeHost(d), label: label.trim() };
                });
            } else throw new ValidationError(`${field}.${k}`);
        }
        return out;
    },
    // Trusted plugins from <dataDir>/plugins (read at startup).
    plugins: (field, v) => {
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
        const out = {};
        for (const k of Object.keys(v)) {
            if (k === 'enabled') out.enabled = bool(`${field}.enabled`, v.enabled);
            else if (k === 'list') {
                if (!Array.isArray(v.list) || v.list.length > 20 || !v.list.every((n) => typeof n === 'string' && /^[a-z0-9][a-z0-9_-]{0,40}$/.test(n))) throw new ValidationError(`${field}.list`);
                out.list = [...new Set(v.list)];
            } else throw new ValidationError(`${field}.${k}`);
        }
        return out;
    },
    webhooks: (field, v) => {
        if (!Array.isArray(v) || v.length > 20) throw new ValidationError(field);
        const ids = new Set();
        return v.map((h, i) => {
            const f = `${field}.${i}`;
            if (!h || typeof h !== 'object' || !/^[a-z0-9_-]{1,32}$/.test(String(h.id)) || ids.has(h.id)) throw new ValidationError(`${f}.id`);
            ids.add(h.id);
            let u;
            try {
                u = new URL(String(h.url));
            } catch {
                throw new ValidationError(`${f}.url`);
            }
            if (u.protocol !== 'https:' || u.username || u.password) throw new ValidationError(`${f}.url`);
            const out = { id: h.id, url: u.toString(), enabled: h.enabled === undefined ? true : bool(`${f}.enabled`, h.enabled) };
            if (h.events !== undefined) {
                if (!Array.isArray(h.events) || h.events.length > 50 || !h.events.every((e) => typeof e === 'string' && /^(\*|[a-z0-9]+(\.[a-z0-9*]+)*)$/i.test(e))) throw new ValidationError(`${f}.events`);
                out.events = h.events;
            }
            for (const key of Object.keys(h)) if (!['id', 'url', 'enabled', 'events'].includes(key)) throw new ValidationError(`${f}.${key}`);
            return out;
        });
    },
    notifications: (field, v) => {
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ValidationError(field);
        const out = {};
        for (const k of Object.keys(v)) {
            const x = v[k];
            if (k === 'cooldownMinutes' || k === 'digestMinutes') {
                if (!Number.isInteger(x) || x < 0 || x > 1440) throw new ValidationError(`${field}.${k}`);
                out[k] = x;
            } else if (k === 'quietHours') {
                if (!x || typeof x !== 'object' || Object.keys(x).some((q) => !['enabled', 'start', 'end'].includes(q))) throw new ValidationError(`${field}.quietHours`);
                const q = { enabled: bool(`${field}.quietHours.enabled`, Boolean(x.enabled)) };
                for (const h of ['start', 'end']) {
                    if (x[h] === undefined) continue;
                    if (!Number.isInteger(x[h]) || x[h] < 0 || x[h] > 23) throw new ValidationError(`${field}.quietHours.${h}`);
                    q[h] = x[h];
                }
                out.quietHours = q;
            } else if (k === 'channels') {
                if (!Array.isArray(x) || x.length > 20) throw new ValidationError(`${field}.channels`);
                const ids = new Set();
                out.channels = x.map((ch, i) => {
                    const f = `${field}.channels.${i}`;
                    if (!ch || typeof ch !== 'object' || !/^[a-z0-9_-]{1,32}$/.test(String(ch.id)) || ids.has(ch.id)) throw new ValidationError(`${f}.id`);
                    ids.add(ch.id);
                    if (!['discord', 'telegram', 'webhook'].includes(ch.type)) throw new ValidationError(`${f}.type`);
                    const c = { id: ch.id, type: ch.type, enabled: ch.enabled === undefined ? true : bool(`${f}.enabled`, ch.enabled) };
                    if (ch.events !== undefined) {
                        if (!Array.isArray(ch.events) || ch.events.length > 30 || !ch.events.every((e) => typeof e === 'string' && /^(\*|[a-z]+(\.[a-z*]+)?)$/i.test(e))) throw new ValidationError(`${f}.events`);
                        c.events = ch.events;
                    }
                    if (ch.minSeverity !== undefined) {
                        if (!['info', 'warning', 'critical'].includes(ch.minSeverity)) throw new ValidationError(`${f}.minSeverity`);
                        c.minSeverity = ch.minSeverity;
                    }
                    if (ch.type === 'telegram') {
                        if (!/^-?\d{1,20}$|^@[A-Za-z0-9_]{5,32}$/.test(String(ch.chatId || ''))) throw new ValidationError(`${f}.chatId`);
                        c.chatId = String(ch.chatId);
                    }
                    if (ch.type === 'webhook') {
                        let u;
                        try {
                            u = new URL(String(ch.url));
                        } catch {
                            throw new ValidationError(`${f}.url`);
                        }
                        if (u.protocol !== 'https:' || u.username || u.password) throw new ValidationError(`${f}.url`);
                        c.url = u.toString();
                    }
                    for (const key of Object.keys(ch)) if (!['id', 'type', 'enabled', 'events', 'minSeverity', 'chatId', 'url'].includes(key)) throw new ValidationError(`${f}.${key}`);
                    return c;
                });
            } else throw new ValidationError(`${field}.${k}`);
        }
        return out;
    },
};

function readJsonFile(file, fallback) {
    try {
        return JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch (e) {
        if (e.code === 'ENOENT') return fallback;
        throw e;
    }
}

function createSettings({ dataDir, env = process.env, log, hashLegacyPassword }) {
    const configPath = path.join(dataDir, 'config.json');
    const secretsPath = path.join(dataDir, 'secrets.json');
    let fileConfig = {};
    let secrets = {};
    let envSecrets = {};
    let effective = {};

    function rebuild() {
        effective = { ...DEFAULTS, ...fileConfig, ...secrets, ...envSecrets };
        effective.ipWhitelist = (Array.isArray(effective.ipWhitelist) ? effective.ipWhitelist : [])
            .map((v) => {
                try {
                    return ipOrCidrItem('ipWhitelist', v);
                } catch {
                    return null;
                }
            })
            .filter(Boolean);
        if (typeof effective.maintenanceMode !== 'boolean') effective.maintenanceMode = false;
        if (!LOCALES.includes(effective.language)) effective.language = DEFAULTS.language;
        // The platform's language is the default of t() in this process
        // (server, workers, CLI): one settings store per process.
        setLocale(effective.language);
    }

    function readEnv() {
        envSecrets = {};
        for (const [key, name] of Object.entries(ENV_SECRETS)) {
            if (typeof env[name] === 'string' && env[name] !== '') envSecrets[key] = env[name];
        }
    }

    function saveSecrets() {
        writeJsonAtomic(secretsPath, secrets, { mode: 0o600 });
    }
    function saveConfig() {
        writeJsonAtomic(configPath, fileConfig);
    }

    // Moves secrets found in config.json into secrets.json; hashes a v2
    // plaintext dashboard password. Returns true if files were rewritten.
    function migrate() {
        let changed = false;
        for (const key of SECRET_KEYS) {
            if (key in fileConfig) {
                if (fileConfig[key] && !secrets[key]) secrets[key] = fileConfig[key];
                delete fileConfig[key];
                changed = true;
            }
        }
        for (const key of LEGACY_SECRET_KEYS) {
            if (key in fileConfig) {
                const plain = fileConfig[key];
                if (plain && !secrets.dashboardPasswordHash && hashLegacyPassword) {
                    secrets.dashboardPasswordHash = hashLegacyPassword(plain);
                    if (log) log.info('[CONFIG] plaintext dashboard password migrated to a scrypt hash');
                }
                delete fileConfig[key];
                changed = true;
            }
        }
        if ('version' in fileConfig) {
            delete fileConfig.version; // the version comes from package.json
            changed = true;
        }
        if (changed) {
            saveSecrets();
            saveConfig();
        }
        return changed;
    }

    function load() {
        fileConfig = readJsonFile(configPath, {});
        if (!fileConfig || typeof fileConfig !== 'object' || Array.isArray(fileConfig)) {
            throw new Error('config.json must contain a JSON object');
        }
        secrets = readJsonFile(secretsPath, {}) || {};
        readEnv();
        migrate();
        rebuild();
        // Tighten permissions on an existing secrets file (POSIX only).
        if (process.platform !== 'win32' && fs.existsSync(secretsPath)) {
            const mode = fs.statSync(secretsPath).mode & 0o777;
            if (mode !== 0o600) fs.chmodSync(secretsPath, 0o600);
        }
    }

    // Validates every key first, then applies all of them (all or nothing).
    // Throws ValidationError naming the first bad field.
    function update(patch) {
        if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw new ValidationError('body');
        const cleaned = {};
        for (const [key, value] of Object.entries(patch)) {
            if (!Object.prototype.hasOwnProperty.call(WRITABLE, key)) throw new ValidationError(key);
            if (key in envSecrets) throw new ValidationError(key); // managed by the environment
            cleaned[key] = WRITABLE[key](key, value);
        }
        let secretsChanged = false;
        let configChanged = false;
        for (const [key, value] of Object.entries(cleaned)) {
            if (SECRET_KEYS.includes(key)) {
                if (value === '') delete secrets[key];
                else secrets[key] = value;
                secretsChanged = true;
            } else {
                fileConfig[key] = value;
                configChanged = true;
            }
        }
        if (secretsChanged) saveSecrets();
        if (configChanged) saveConfig();
        rebuild();
        return Object.keys(cleaned);
    }

    function setSecret(key, value) {
        if (!SECRET_KEYS.includes(key)) throw new Error(`not a secret: ${key}`);
        if (value === undefined || value === null || value === '') delete secrets[key];
        else secrets[key] = value;
        saveSecrets();
        rebuild();
    }

    // What the dashboard may see: settings plus { set, source } per secret.
    function publicView() {
        const out = {};
        for (const [k, v] of Object.entries(effective)) {
            if (!SECRET_KEYS.includes(k) && !LEGACY_SECRET_KEYS.includes(k)) out[k] = v;
        }
        out.secrets = {};
        for (const key of SECRET_KEYS) {
            const source = key in envSecrets ? 'env' : key in secrets ? 'file' : null;
            out.secrets[key] = { set: Boolean(source), source };
        }
        return out;
    }

    return {
        secretsInConfigFile: () => [...SECRET_KEYS, ...LEGACY_SECRET_KEYS].some((k) => k in fileConfig),
        load,
        update,
        setSecret,
        publicView,
        get: () => effective,
        paths: { configPath, secretsPath },
    };
}

module.exports = { createSettings, ValidationError, SECRET_KEYS, WRITABLE, DEFAULTS };
