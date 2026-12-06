'use strict';

// Outbound webhooks for integrations: every change made through the
// dashboard or API (the audit events, e.g. ban.created, vhost.added,
// rule.updated, config.updated) and automatic bans (ban.created with source
// honeypot, rateLimit, waf...) are POSTed as JSON to the URLs in the setting
// `webhooks` whose `events` match:
//   { id, event, time, data }
// Signed like notification webhooks: X-Dasii-Timestamp and
// X-Dasii-Signature: sha256=HMAC(notifyWebhookSecret, `${ts}.${body}`).
// X-Dasii-Delivery carries the payload id; it and the body stay the same on
// every try, so receivers can drop duplicates by it. Timestamp and signature
// are made fresh for each try.
//
// Retry policy: network errors, timeouts, 5xx, 408 and 429 are retried up
// to 3 times, after 1 s, 10 s and 60 s (each +-20 % jitter). A Retry-After
// answer (seconds or HTTP date) can only lengthen the scheduled delay
// (capped at 2 minutes), so "Retry-After: 0" cannot burn every try at once.
// Other answers (3xx, other 4xx), refused (internal) addresses and
// certificate errors are final. A retry is dropped (counted as failed) when
// its hook was removed, disabled or got another URL in the meantime. Each
// try has a total deadline (timeoutMs), also for a receiver that trickles
// its answer. Deliveries wait in memory (at most 1000 pending,
// newer events are dropped beyond that) and never block the caller; the
// last 50 results are kept for the status view and every final failure is
// logged.

const crypto = require('crypto');
const https = require('https');
const { matches } = require('./notifier');
const { safeLookup, urlAllowed, guardSocket } = require('../util/safe-lookup');

const MAX_QUEUE = 1000;
const RETRY_MS = [1000, 10000, 60000];
const JITTER = 0.2;
const MAX_RETRY_AFTER_MS = 120000;

// TLS certificate problems do not fix themselves within two minutes.
const TLS_FINAL = /^(?:ERR_TLS_|CERT_|DEPTH_ZERO|UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER|SELF_SIGNED|ERR_SSL_)/;

// True when another try may succeed.
function retryable(err, status) {
    if (err) return err.code !== 'EBLOCKED' && !TLS_FINAL.test(String(err.code || ''));
    return status >= 500 || status === 429 || status === 408;
}

// Retry-After header value (delta seconds or HTTP date) in ms, or null.
function retryAfterMs(value, nowMs = Date.now()) {
    if (value === undefined || value === null) return null;
    const s = String(value).trim();
    if (/^\d+$/.test(s)) return Number(s) * 1000;
    const at = Date.parse(s);
    return Number.isFinite(at) ? Math.max(0, at - nowMs) : null;
}

function createWebhooks({
    getConfig,
    log,
    now = () => Date.now(),
    send = defaultSend,
    setTimer = setTimeout,
    retryDelays = RETRY_MS,
    random = Math.random,
    maxRetryAfterMs = MAX_RETRY_AFTER_MS,
    maxQueue = MAX_QUEUE,
}) {
    const recent = [];
    let queued = 0;
    const counters = { delivered: 0, failed: 0, dropped: 0, retried: 0 };

    function hooks() {
        const list = getConfig().webhooks;
        return Array.isArray(list) ? list.filter((h) => h && h.enabled !== false && typeof h.url === 'string' && h.url.startsWith('https://')) : [];
    }

    function record(entry) {
        recent.unshift(entry);
        if (recent.length > 50) recent.pop();
    }

    function delayFor(tries, info) {
        const scheduled = Math.max(0, Math.round(retryDelays[tries] * (1 + (random() * 2 - 1) * JITTER)));
        const after = retryAfterMs(info && info.retryAfter, now());
        return after === null ? scheduled : Math.min(Math.max(after, scheduled), maxRetryAfterMs);
    }

    function fail(hook, payload, tries, err, status, again) {
        queued--;
        counters.failed++;
        const error = err ? String(err.message || err).slice(0, 120) : null;
        record({ hook: hook.id, event: payload.event, id: payload.id, time: now(), status: status || 0, error, tries: tries + 1 });
        // Only the hook id is logged: the URL may carry a token.
        const reason = err ? err.code || error : `HTTP ${status}`;
        log.error(`[WEBHOOK] delivery ${payload.id} to hook ${hook.id} (${payload.event}) failed after ${tries + 1} ${tries ? 'tries' : 'try'}${again ? '' : ', not retried'}: ${reason}`);
    }

    function attempt(hook, payload, body, tries) {
        // A retry only goes to a hook that still exists with the same URL.
        if (tries > 0 && !hooks().some((h) => h.id === hook.id && h.url === hook.url)) {
            return fail(hook, payload, tries - 1, Object.assign(new Error('hook removed or changed'), { code: 'EHOOKGONE' }), 0, false);
        }
        const ts = String(Math.floor(now() / 1000));
        const headers = { 'Content-Type': 'application/json', 'X-Dasii-Event': payload.event, 'X-Dasii-Delivery': payload.id, 'X-Dasii-Timestamp': ts };
        const secret = getConfig().notifyWebhookSecret;
        if (secret) headers['X-Dasii-Signature'] = `sha256=${crypto.createHmac('sha256', secret).update(`${ts}.${body}`).digest('hex')}`;
        const done = (err, status, info) => {
            if (!err && status >= 200 && status < 300) {
                queued--;
                counters.delivered++;
                record({ hook: hook.id, event: payload.event, id: payload.id, time: now(), status, tries: tries + 1 });
                return;
            }
            const again = retryable(err, status);
            if (again && tries < retryDelays.length) {
                counters.retried++;
                const timer = setTimer(() => attempt(hook, payload, body, tries + 1), delayFor(tries, info));
                if (timer && typeof timer.unref === 'function') timer.unref();
                return;
            }
            fail(hook, payload, tries, err, status, again);
        };
        // A sender that throws must not leave the delivery counted as queued.
        try {
            send(hook.url, body, headers, done);
        } catch (e) {
            done(e, 0);
        }
    }

    function emit(event, data) {
        const list = hooks().filter((h) => matches(h.events || ['*'], event));
        if (!list.length) return 0;
        const payload = { id: crypto.randomUUID(), event, time: now(), data: data || {} };
        const body = JSON.stringify(payload);
        let n = 0;
        for (const hook of list) {
            if (queued >= maxQueue) {
                counters.dropped++;
                continue;
            }
            queued++;
            n++;
            attempt(hook, payload, body, 0);
        }
        return n;
    }

    function status() {
        // URLs may carry secrets in their path: only the origin is shown.
        return { hooks: hooks().map((h) => ({ id: h.id, url: redactUrl(h.url), events: h.events || ['*'] })), queued, ...counters, recent: recent.slice() };
    }

    return { emit, status };
}

// Builds the HTTP sender: send(url, body, headers, done) calls
// done(err, status, { retryAfter }) exactly once. The options exist for
// tests (plain HTTP to a local server); production uses the SSRF-guarded
// default.
function createSend({ request = https.request, lookup = safeLookup, checkUrl = urlAllowed, guard = guardSocket, timeoutMs = 10000 } = {}) {
    return function send(url, body, headers, done) {
        let finished = false;
        const end = (err, status, info) => {
            if (finished) return;
            finished = true;
            done(err, status, info || {});
        };
        // Internal targets are refused: IP literals here, names in safeLookup,
        // and the connected address in guardSocket (SSRF).
        if (!checkUrl(url)) return end(Object.assign(new Error('blocked address'), { code: 'EBLOCKED' }), 0);
        const options = { method: 'POST', headers: { ...headers, 'Content-Length': Buffer.byteLength(body) }, timeout: timeoutMs };
        if (lookup) options.lookup = lookup;
        const req = request(url, options, (res) => {
            const info = { retryAfter: res.headers['retry-after'] };
            res.on('error', (e) => end(e, 0));
            res.on('end', () => end(null, res.statusCode, info));
            res.resume();
        });
        if (guard) guard(req);
        req.on('timeout', () => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));
        // The socket timeout only covers idle gaps: a total deadline too.
        const deadline = setTimeout(() => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })), timeoutMs);
        if (typeof deadline.unref === 'function') deadline.unref();
        req.on('close', () => clearTimeout(deadline));
        req.on('error', (e) => end(e, 0));
        req.end(body);
    };
}

const defaultSend = createSend();

function redactUrl(url) {
    try {
        const u = new URL(url);
        return u.pathname === '/' && !u.search ? u.origin : `${u.origin}/…`;
    } catch {
        return '';
    }
}

module.exports = { createWebhooks, createSend, retryable, retryAfterMs, redactUrl };
