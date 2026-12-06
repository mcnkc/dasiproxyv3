'use strict';

// Notification center. Events have stable English codes; message text is
// in the configured language from locales/ (notify.events.*).
//
// Channels (settings `notifications.channels`):
//   discord   webhook URL from the secret discordWebhook
//   telegram  bot token from the secret telegramBotToken, `chatId`
//   webhook   `url` (https); body signed with HMAC-SHA256 using the secret
//             notifyWebhookSecret: X-Dasii-Signature: sha256=<hex> over
//             `${timestamp}.${body}`, timestamp in X-Dasii-Timestamp
// Without `notifications.channels` there is one Discord channel for every
// event (the v3.0 behaviour).
//
// Each channel has `events` (codes or prefixes like "attack.*", "*") and
// `minSeverity` (info < warning < critical). Shared rules:
//   dedup        one alert per (event, domain) per cooldownMinutes
//   resolved     upstream.up / attack.ended only after a sent opener
//   quiet hours  non-critical alerts are held and go out in the digest
//   digest       held alerts are summarised every digestMinutes (and when
//                quiet hours end)

const crypto = require('crypto');
const https = require('https');
const { t, intlTag } = require('../i18n');
const { safeLookup, urlAllowed, guardSocket } = require('../util/safe-lookup');

const RESOLVES = { 'upstream.up': 'upstream.down', 'attack.ended': 'attack.started' };
const SEVERITY = {
    'upstream.down': 'critical',
    'attack.started': 'critical',
    'attack.escalated': 'critical',
    'certs.expired': 'critical',
    'attack.elevated': 'warning',
    'cloudflare.drift': 'warning',
    'certs.expiring': 'warning',
    'admin.access': 'info',
    'upstream.up': 'info',
    'attack.ended': 'info',
    test: 'info',
};
const RANK = { info: 0, warning: 1, critical: 2 };
// Marker for defaultPost: admin-configured webhook URLs use safeLookup.
const SAFE = Symbol('safeLookup');
const COLOR = { critical: 0xe5645f, warning: 0xe2a33b, info: 0x4cb782 };
const MAX_HELD = 500;

const DEFAULTS = { cooldownMinutes: 5, quietHours: { enabled: false, start: 23, end: 7 }, digestMinutes: 60 };

function matches(patterns, event) {
    for (const p of patterns || ['*']) {
        if (p === '*' || p === event) return true;
        if (p.endsWith('.*') && event.startsWith(p.slice(0, -1))) return true;
    }
    return false;
}

function hourIn(tz, ms) {
    try {
        return Number(new Intl.DateTimeFormat('en-GB', { timeZone: tz, hour: '2-digit', hourCycle: 'h23' }).format(new Date(ms)));
    } catch {
        return new Date(ms).getUTCHours();
    }
}
function inQuiet(q, hour) {
    if (!q || !q.enabled || q.start === q.end) return false;
    return q.start < q.end ? hour >= q.start && hour < q.end : hour >= q.start || hour < q.end;
}

function createNotifier({ getConfig, log, now = () => Date.now(), post = defaultPost, timeZone = () => 'Europe/Istanbul' }) {
    const last = new Map(); // `${event}|${domain}` -> time
    const openIncidents = new Set();
    const held = []; // { event, domain, time, severity }
    let lastDigest = now();
    let wasQuiet = false;
    const sent = { total: 0, failed: 0, held: 0, digests: 0, lastError: null };

    function settings() {
        const raw = getConfig().notifications || {};
        return { ...DEFAULTS, ...raw, quietHours: { ...DEFAULTS.quietHours, ...(raw.quietHours || {}) } };
    }
    function channels() {
        const c = getConfig();
        const list = Array.isArray((c.notifications || {}).channels) ? c.notifications.channels : [{ id: 'discord', type: 'discord', enabled: true, events: ['*'] }];
        return list.filter((ch) => ch && ch.enabled !== false);
    }

    function onError(err) {
        sent.failed++;
        sent.lastError = String(err && err.message ? err.message : err).slice(0, 200);
        log.error('[NOTIFY ERROR]', sent.lastError);
    }

    function format(ms) {
        try {
            return new Intl.DateTimeFormat(intlTag(), { timeZone: timeZone(), dateStyle: 'short', timeStyle: 'medium' }).format(new Date(ms));
        } catch {
            return new Date(ms).toISOString();
        }
    }

    // Builds a channel-neutral message.
    function message(event, domain, detail, t0) {
        const ek = event.replace(/\./g, '_');
        const fields = [
            [t('notify.domain'), domain],
            [t('notify.time'), format(t0)],
        ];
        if (detail && typeof detail === 'object') {
            for (const [k, v] of Object.entries(detail).slice(0, 6)) fields.push([t(`notify.fields.${k}`), String(v).slice(0, 200)]);
        } else if (detail) fields.push([t('notify.error'), String(detail).slice(0, 200)]);
        const severity = SEVERITY[event] || 'info';
        return { event, severity, domain, time: t0, title: t(`notify.events.${ek}.title`), body: t(`notify.events.${ek}.body`, { domain }), fields };
    }

    // Sends to one channel; returns false when the channel is not usable.
    function deliver(ch, m) {
        const c = getConfig();
        if (ch.type === 'discord') {
            const url = c.discordWebhook;
            if (!url || !url.startsWith('https://')) return false;
            const mention = m.severity === 'critical';
            post(
                url,
                {
                    content: mention ? '@here' : undefined,
                    allowed_mentions: { parse: mention ? ['everyone'] : [] },
                    embeds: [{ title: m.title, description: m.body, color: COLOR[m.severity], fields: m.fields.map(([name, value]) => ({ name, value: `\`${value}\``, inline: true })), footer: { text: t('notify.footer') } }],
                },
                {},
                onError
            );
            return true;
        }
        if (ch.type === 'telegram') {
            const token = c.telegramBotToken;
            if (!token || !ch.chatId) return false;
            const text = [m.title, m.body, '', ...m.fields.map(([k, v]) => `${k}: ${v}`)].join('\n');
            post(`https://api.telegram.org/bot${token}/sendMessage`, { chat_id: ch.chatId, text, disable_web_page_preview: true }, {}, onError);
            return true;
        }
        if (ch.type === 'webhook') {
            if (!ch.url || !ch.url.startsWith('https://')) return false;
            const body = JSON.stringify({ event: m.event, severity: m.severity, domain: m.domain, time: m.time, title: m.title, body: m.body, fields: Object.fromEntries(m.fields) });
            const ts = String(Math.floor(m.time / 1000));
            const headers = { 'X-Dasii-Timestamp': ts, 'X-Dasii-Event': m.event };
            if (c.notifyWebhookSecret) headers['X-Dasii-Signature'] = `sha256=${crypto.createHmac('sha256', c.notifyWebhookSecret).update(`${ts}.${body}`).digest('hex')}`;
            post(ch.url, body, { ...headers, [SAFE]: true }, onError);
            return true;
        }
        return false;
    }

    function fanOut(m, { onlyChannel = null, force = false } = {}) {
        let n = 0;
        for (const ch of channels()) {
            if (onlyChannel && ch.id !== onlyChannel) continue;
            if (!force && (!matches(ch.events, m.event) || RANK[m.severity] < RANK[ch.minSeverity || 'info'])) continue;
            if (deliver(ch, m)) n++;
        }
        sent.total += n;
        return n;
    }

    function notify(event, domain, detail) {
        if (RESOLVES[event] && !openIncidents.has(`${RESOLVES[event]}|${domain}`)) return false;
        const s = settings();
        const key = `${event}|${domain}`;
        const t0 = now();
        const cooldown = Math.max(0, Number(s.cooldownMinutes) || 0) * 60000;
        if (t0 - (last.get(key) || 0) < cooldown) return false;
        last.set(key, t0);
        if (last.size > 2000) for (const [k, at] of last) if (t0 - at >= cooldown) last.delete(k);
        if (Object.values(RESOLVES).includes(event)) openIncidents.add(key);
        if (RESOLVES[event]) openIncidents.delete(`${RESOLVES[event]}|${domain}`);
        const m = message(event, domain, detail, t0);
        // Quiet hours: only critical alerts go out now.
        if (m.severity !== 'critical' && inQuiet(s.quietHours, hourIn(timeZone(), t0))) {
            if (held.length < MAX_HELD) held.push({ event, domain, time: t0, severity: m.severity });
            sent.held++;
            return 'held';
        }
        return fanOut(m) > 0;
    }

    // Sends the digest of held alerts; called by tick().
    function flushDigest() {
        if (!held.length) return 0;
        const counts = new Map();
        for (const h of held) counts.set(h.event, (counts.get(h.event) || 0) + 1);
        const t0 = now();
        const lines = [...counts].map(([e, n]) => [t(`notify.events.${e.replace(/\./g, '_')}.title`), String(n)]);
        const m = { event: 'digest', severity: 'info', domain: 'global', time: t0, title: t('notify.digest.title'), body: t('notify.digest.body', { n: held.length }), fields: lines.slice(0, 10) };
        held.length = 0;
        sent.digests++;
        lastDigest = t0;
        return fanOut(m, { force: true });
    }

    // Periodic: digest when quiet hours end or every digestMinutes.
    function tick() {
        const s = settings();
        const t0 = now();
        const quiet = inQuiet(s.quietHours, hourIn(timeZone(), t0));
        const ended = wasQuiet && !quiet;
        wasQuiet = quiet;
        if (quiet) return 0;
        if (ended || (s.digestMinutes > 0 && t0 - lastDigest >= s.digestMinutes * 60000)) return flushDigest();
        return 0;
    }

    // Test message to one channel (dashboard button); ignores routing.
    function test(channelId) {
        const ch = channels().find((c) => c.id === channelId);
        if (!ch) return { ok: false, code: 'notify.unknownChannel' };
        const m = message('test', 'test', null, now());
        return deliver(ch, m) ? { ok: true } : { ok: false, code: 'notify.notConfigured' };
    }

    function status() {
        const s = settings();
        return { ...sent, heldNow: held.length, quietNow: inQuiet(s.quietHours, hourIn(timeZone(), now())), channels: channels().map((c) => ({ id: c.id, type: c.type, events: c.events || ['*'], minSeverity: c.minSeverity || 'info' })) };
    }

    // True while quiet hours hold back non-critical alerts.
    const isQuiet = () => inQuiet(settings().quietHours, hourIn(timeZone(), now()));

    return { notify, tick, test, status, flushDigest, isQuiet };
}

// POST JSON (object) or a prepared string body with extra headers.
function defaultPost(url, body, headers, onError) {
    const data = typeof body === 'string' ? body : JSON.stringify(body);
    const safe = Boolean(headers && headers[SAFE]);
    if (safe && !urlAllowed(url)) return onError(new Error('blocked address'));
    const req = https.request(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data), ...headers }, timeout: 10000, ...(safe ? { lookup: safeLookup } : {}) }, (res) => {
        res.resume();
        if (res.statusCode >= 400) onError(new Error(`HTTP ${res.statusCode}`));
    });
    if (safe) guardSocket(req);
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', onError);
    req.end(data);
}

module.exports = { createNotifier, matches, inQuiet, SEVERITY };
