'use strict';

// Built-in rule packs. They are the v3.0 hard-coded checks, moved into the
// rule engine's ordered list so they can be reordered against user rules.
// Behaviour (statuses, reason codes, side effects, trace steps) is unchanged;
// test/rules-equivalence.test.js compares them with the v3.0 logic.
//
// Each pack maps to existing settings instead of holding its own state:
//   builtin:honeypot    honeypotEnabled, honeypotPaths, honeypotBanMinutes
//   builtin:waf         wafMode (block = enforce, monitor, off = disabled)
//   builtin:method      allowedMethods / route.methods        (always on)
//   builtin:user-agent  minUserAgentLength / route option     (always on)
//   builtin:bots        botRulesEnabled, botPolicy, blockAIBots, verifySearchBots
//   builtin:country     blockedCountries (empty list = off)
// run(facts, env) returns { result, detail, decision }; result 'none' adds
// no trace step.

const waf = require('../proxy/waf');
const bots = require('../security/bots');

const DEFAULT_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
const DEFAULT_HONEYPOTS = [
    '/wp-login.php',
    '/xmlrpc.php',
    '/wp-admin/setup-config.php',
    '/phpmyadmin',
    '/pma',
    '/.aws/credentials',
    '/.git/config',
    '/.env',
    '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php',
    '/cgi-bin/luci',
    '/boaform/admin/formLogin',
];
const DEFAULT_PRIORITY = {
    'builtin:honeypot': 100,
    'builtin:waf': 200,
    'builtin:method': 300,
    'builtin:user-agent': 400,
    'builtin:bots': 500,
    'builtin:country': 600,
};

const reject = (status, reason, extra = {}) => ({ action: 'reject', status, reason, ...extra });
const PASS = { result: 'pass' };
const SKIP = { result: 'skip' };
const NONE = { result: 'none' };

// Lower-case path without query, for honeypot matching.
function pathOf(url) {
    const q = url.indexOf('?');
    return (q < 0 ? url : url.slice(0, q)).toLowerCase();
}

// Honeypot hits from browsers never ban: a link or <img src=".../wp-login.php">
// planted elsewhere must not get real visitors banned. Browsers always send
// Sec-Fetch-Site; scanners and scripts do not. A scanner that fakes the
// header still gets the 403 and still meets the WAF and rate limit; it only
// avoids the extra ban, which is the safer side of this trade-off.
const fromBrowser = (req) => req.headers['sec-fetch-site'] !== undefined;

function builtinEntries(config, priorityOverride = {}) {
    const honeypots = new Set((Array.isArray(config.honeypotPaths) ? config.honeypotPaths : DEFAULT_HONEYPOTS).map((p) => p.toLowerCase()));
    const honeypotEnabled = config.honeypotEnabled !== false;
    const wafMode = config.wafMode || 'block';
    const globalMethods = new Set(Array.isArray(config.allowedMethods) ? config.allowedMethods : DEFAULT_METHODS);
    const globalMinUa = config.minUserAgentLength ?? 5;
    const botsEnabled = config.botRulesEnabled !== false;
    const verifyBots = config.verifySearchBots !== false;
    const countries = new Set((Array.isArray(config.blockedCountries) ? config.blockedCountries : []).map((c) => String(c).toUpperCase()));

    const defs = [
        {
            id: 'builtin:honeypot',
            check: 'honeypot',
            enabled: honeypotEnabled,
            mode: 'enforce',
            run(f, env) {
                const on = honeypotEnabled && f.route.options.honeypot !== false;
                if (!f.whitelisted && on) {
                    const p = pathOf(f.req.url);
                    if (honeypots.has(p)) {
                        // An admin's browser never trips the ban (fromBrowser), and
                        // admin IPs belong on the whitelist, which skips the check.
                        if (env.onHoneypot && !f.dryRun && !fromBrowser(f.req)) env.onHoneypot(f.ip);
                        return { result: 'match', detail: p, decision: reject(403, 'honeypot') };
                    }
                }
                return on ? PASS : SKIP;
            },
        },
        {
            id: 'builtin:waf',
            check: 'waf',
            enabled: wafMode !== 'off',
            mode: wafMode === 'monitor' ? 'monitor' : 'enforce',
            run(f, env) {
                if (wafMode === 'off') return SKIP;
                const rule = waf.inspect(f.req.url) || waf.inspectHeaders(f.req.headers);
                if (rule === 'bad-encoding') return { result: 'match', detail: rule, decision: reject(400, 'waf.badEncoding') };
                if (rule === 'too-long') return { result: 'match', detail: rule, decision: reject(414, 'waf.tooLong') };
                if (rule && wafMode === 'block') return { result: 'match', detail: rule, decision: reject(403, 'waf.blocked', { rule }) };
                if (rule) {
                    if (env.onWafMatch && !f.dryRun) env.onWafMatch(rule, f.ctx, f.req);
                    return { result: 'monitor', detail: rule };
                }
                return PASS;
            },
        },
        {
            // Methods and the minimum User-Agent length are per route, falling
            // back to the global settings. 405 tells clients which methods work.
            id: 'builtin:method',
            check: 'method',
            enabled: true,
            mode: 'enforce',
            locked: true,
            run(f) {
                const methods = f.route.methods || globalMethods;
                if (!methods.has(f.method)) return { result: 'match', detail: f.method, decision: reject(405, 'method.notAllowed', { allow: [...methods].join(', ') }) };
                return PASS;
            },
        },
        {
            id: 'builtin:user-agent',
            check: 'userAgent',
            enabled: true,
            mode: 'enforce',
            locked: true,
            run(f) {
                const min = f.route.options.minUserAgentLength ?? globalMinUa;
                if (f.userAgent.length < min) return { result: 'match', decision: reject(403, 'ua.missing') };
                return PASS;
            },
        },
        {
            id: 'builtin:bots',
            check: 'bot',
            enabled: botsEnabled,
            mode: 'enforce',
            run(f, env) {
                if (!botsEnabled) return SKIP;
                const bot = f.bot;
                if (!bot) return PASS;
                f.ctx.bot = bot;
                if (bots.policyFor(config, bot.category) === 'block') {
                    return { result: 'match', detail: `${bot.category}:${bot.name}`, decision: reject(403, 'bot.blocked', { rule: bot.category, textKey: 'proxy.aiBlocked' }) };
                }
                if (bot.category === 'search-engines' && env.botVerifier && verifyBots) {
                    // The first request of an unknown crawler IP passes while DNS
                    // is checked in the background; later ones use the result.
                    const verdict = env.botVerifier.status(f.ip, bot.name);
                    if (verdict === 'fake') return { result: 'match', detail: `fake:${bot.name}`, decision: reject(403, 'bot.fake', { rule: bot.name }) };
                    return { result: 'pass', detail: `${bot.name}:${verdict}` };
                }
                return { result: 'pass', detail: `${bot.category}:${bot.name}` };
            },
        },
        {
            id: 'builtin:country',
            check: 'country',
            enabled: countries.size > 0,
            mode: 'enforce',
            run(f) {
                if (countries.size === 0) return NONE;
                const c = f.country;
                if (!f.whitelisted && c && countries.has(c)) return { result: 'match', detail: c, decision: reject(403, 'country.blocked', { rule: c }) };
                return PASS;
            },
        },
    ];
    return defs.map((d) => ({
        ...d,
        builtin: true,
        usesRate: false,
        priority: Number.isInteger(priorityOverride[d.id]) ? priorityOverride[d.id] : DEFAULT_PRIORITY[d.id],
    }));
}

module.exports = { builtinEntries, DEFAULT_PRIORITY, DEFAULT_HONEYPOTS, DEFAULT_METHODS };
