'use strict';

// Outbound webhook delivery against a local HTTP server: retry policy
// (5xx, 429, network errors, timeouts), final answers (other 4xx), the
// Retry-After cap, jitter and the pending limit. Delays are captured by an
// injected timer, so no test waits for real backoff.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const http = require('http');
const { createWebhooks, createSend, retryAfterMs, retryable } = require('../src/integrations/webhooks');

const SECRET = 'shared-secret-123456';

// Fake receiver: `script` returns [status, headers] per call, or 'reset' /
// 'hang' to drop or stall the connection.
async function startReceiver(script) {
    const calls = [];
    const server = http.createServer((req, res) => {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
            calls.push({ headers: req.headers, body });
            const step = script(calls.length);
            if (step === 'reset') return req.socket.destroy();
            if (step === 'hang') return;
            res.writeHead(step[0], step[1] || {});
            res.end();
        });
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    return {
        calls,
        url: `https://hooks.example.com:${server.address().port}/in/SECRETPATH`,
        port: server.address().port,
        close: () => new Promise((r) => (server.closeAllConnections(), server.close(r))),
    };
}

// The webhook URLs must be https; the test sender rewrites them to the
// local plain-HTTP receiver.
function localSend(port, opts = {}) {
    return createSend({
        request: (url, options, cb) => {
            const u = new URL(url);
            return http.request({ ...options, host: '127.0.0.1', port, path: u.pathname }, cb);
        },
        lookup: null,
        checkUrl: () => true,
        guard: null,
        ...opts,
    });
}

function setup(rx, extra = {}) {
    const delays = [];
    const errors = [];
    const hooks = createWebhooks({
        getConfig: () => ({ notifyWebhookSecret: SECRET, webhooks: [{ id: 'siem', url: rx.url }] }),
        log: { info() {}, warn() {}, error: (m) => errors.push(m) },
        send: localSend(rx.port, extra.sendOpts),
        random: () => 0.5, // no jitter
        setTimer: (fn, ms) => {
            delays.push(ms);
            setImmediate(fn);
        },
        ...extra.options,
    });
    return { hooks, delays, errors };
}

async function settle(hooks) {
    const until = Date.now() + 10000;
    while (hooks.status().queued > 0) {
        if (Date.now() > until) throw new Error('deliveries did not settle');
        await new Promise((r) => setTimeout(r, 5));
    }
}

test('webhook delivered on the first try', async () => {
    const rx = await startReceiver(() => [204]);
    try {
        const { hooks, delays, errors } = setup(rx);
        assert.equal(hooks.emit('ban.created', { target: '1.2.3.4' }), 1);
        await settle(hooks);
        assert.equal(rx.calls.length, 1);
        assert.deepEqual(delays, []);
        assert.deepEqual(errors, []);
        const s = hooks.status();
        assert.equal(s.delivered, 1);
        assert.equal(s.recent[0].tries, 1);
        const h = rx.calls[0].headers;
        assert.equal(h['x-dasii-event'], 'ban.created');
        assert.equal(h['x-dasii-delivery'], JSON.parse(rx.calls[0].body).id);
        const sig = crypto.createHmac('sha256', SECRET).update(`${h['x-dasii-timestamp']}.${rx.calls[0].body}`).digest('hex');
        assert.equal(h['x-dasii-signature'], `sha256=${sig}`);
    } finally {
        await rx.close();
    }
});

test('500, 500, 200: delivered on the third try with the same body and delivery id', async () => {
    const rx = await startReceiver((n) => (n < 3 ? [500] : [200]));
    try {
        const { hooks, delays, errors } = setup(rx);
        hooks.emit('vhost.added', { domain: 'a.test' });
        await settle(hooks);
        assert.equal(rx.calls.length, 3);
        assert.deepEqual(delays, [1000, 10000]);
        assert.equal(new Set(rx.calls.map((c) => c.body)).size, 1);
        assert.equal(new Set(rx.calls.map((c) => c.headers['x-dasii-delivery'])).size, 1);
        for (const c of rx.calls) {
            const sig = crypto.createHmac('sha256', SECRET).update(`${c.headers['x-dasii-timestamp']}.${c.body}`).digest('hex');
            assert.equal(c.headers['x-dasii-signature'], `sha256=${sig}`);
        }
        const s = hooks.status();
        assert.equal(s.delivered, 1);
        assert.equal(s.retried, 2);
        assert.equal(s.recent[0].tries, 3);
        assert.deepEqual(errors, []);
    } finally {
        await rx.close();
    }
});

test('4xx other than 408/429 is final: not retried, failure logged', async () => {
    for (const code of [400, 401, 404, 410]) {
        const rx = await startReceiver(() => [code]);
        try {
            const { hooks, delays, errors } = setup(rx);
            hooks.emit('rule.updated', {});
            await settle(hooks);
            assert.equal(rx.calls.length, 1, String(code));
            assert.deepEqual(delays, []);
            assert.equal(hooks.status().failed, 1);
            assert.equal(hooks.status().recent[0].status, code);
            assert.equal(errors.length, 1);
            assert.match(errors[0], new RegExp(`not retried: HTTP ${code}`));
        } finally {
            await rx.close();
        }
    }
});

test('gives up after the last retry; the log names the hook, not the URL', async () => {
    const rx = await startReceiver(() => [503]);
    try {
        const { hooks, delays, errors } = setup(rx);
        hooks.emit('config.updated', {});
        await settle(hooks);
        assert.equal(rx.calls.length, 4); // first try + 3 retries
        assert.deepEqual(delays, [1000, 10000, 60000]);
        const s = hooks.status();
        assert.equal(s.failed, 1);
        assert.equal(s.queued, 0);
        assert.equal(s.recent[0].tries, 4);
        assert.equal(errors.length, 1);
        assert.match(errors[0], /hook siem .*failed after 4 tries: HTTP 503/);
        assert.ok(!errors[0].includes('SECRETPATH') && !errors[0].includes('example.com'));
    } finally {
        await rx.close();
    }
});

test('Retry-After is honoured and capped', async () => {
    const rx = await startReceiver((n) => (n === 1 ? [429, { 'Retry-After': '7' }] : n === 2 ? [503, { 'Retry-After': '86400' }] : [200]));
    try {
        const { hooks, delays } = setup(rx, { options: { maxRetryAfterMs: 30000 } });
        hooks.emit('ban.created', {});
        await settle(hooks);
        assert.equal(rx.calls.length, 3);
        assert.deepEqual(delays, [7000, 30000]);
        assert.equal(hooks.status().delivered, 1);
    } finally {
        await rx.close();
    }
    assert.equal(retryAfterMs('120'), 120000);
    assert.equal(retryAfterMs(new Date(Date.UTC(2030, 0, 1, 0, 0, 30)).toUTCString(), Date.UTC(2030, 0, 1)), 30000);
    assert.equal(retryAfterMs('Wed, 21 Oct 2015 07:28:00 GMT', Date.UTC(2030, 0, 1)), 0);
    assert.equal(retryAfterMs('soon'), null);
    assert.equal(retryAfterMs(undefined), null);
});

test('connection resets and timeouts are retried', async () => {
    const rx = await startReceiver((n) => (n === 1 ? 'reset' : n === 2 ? 'hang' : [200]));
    try {
        const { hooks, delays } = setup(rx, { sendOpts: { timeoutMs: 200 } });
        hooks.emit('ban.created', {});
        await settle(hooks);
        assert.equal(rx.calls.length, 3);
        assert.equal(delays.length, 2);
        assert.equal(hooks.status().delivered, 1);
    } finally {
        await rx.close();
    }
    assert.equal(retryable(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }), 0), true);
    assert.equal(retryable(Object.assign(new Error('blocked address'), { code: 'EBLOCKED' }), 0), false);
    assert.equal(retryable(null, 408), true);
    assert.equal(retryable(null, 302), false);
});

test('blocked (internal) addresses are not retried', async () => {
    const delays = [];
    const errors = [];
    const hooks = createWebhooks({
        getConfig: () => ({ webhooks: [{ id: 'local', url: 'https://127.0.0.1/hook' }] }),
        log: { error: (m) => errors.push(m) },
        setTimer: (fn, ms) => delays.push(ms),
    });
    hooks.emit('ban.created', {});
    assert.deepEqual(delays, []);
    assert.equal(hooks.status().failed, 1);
    assert.match(errors[0], /not retried: EBLOCKED/);
});

test('jitter stays within +-20 % of the schedule; pending deliveries are bounded', () => {
    for (const [r, want] of [
        [0, [800, 8000, 48000]],
        [1, [1200, 12000, 72000]],
    ]) {
        const delays = [];
        const hooks = createWebhooks({
            getConfig: () => ({ webhooks: [{ id: 'a', url: 'https://a.example.com/' }] }),
            log: { error() {} },
            random: () => r,
            send: (url, body, headers, done) => done(null, 500),
            setTimer: (fn, ms) => (delays.push(ms), fn()),
        });
        hooks.emit('x', {});
        assert.deepEqual(delays, want);
    }
    const pending = [];
    const hooks = createWebhooks({
        getConfig: () => ({ webhooks: [{ id: 'a', url: 'https://a.example.com/' }] }),
        log: { error() {} },
        maxQueue: 2,
        send: () => {},
        setTimer: (fn) => pending.push(fn),
    });
    assert.equal(hooks.emit('a', {}), 1);
    assert.equal(hooks.emit('b', {}), 1);
    assert.equal(hooks.emit('c', {}), 0);
    assert.equal(hooks.status().queued, 2);
    assert.equal(hooks.status().dropped, 1);
});

test('review fixes: Retry-After never shortens, TLS errors final, removed hook drops its retry, throwing sender, total deadline', async () => {
    const run = (cfg, send, setTimer) => {
        const errors = [];
        const hooks = createWebhooks({ getConfig: () => cfg.value, log: { error: (m) => errors.push(m) }, random: () => 0.5, send, setTimer });
        return { hooks, errors };
    };
    // Retry-After: 0 keeps the schedule.
    const delays = [];
    const cfg = { value: { webhooks: [{ id: 'a', url: 'https://a.example.com/' }] } };
    run(cfg, (u, b, h, done) => done(null, 503, { retryAfter: '0' }), (fn, ms) => (delays.push(ms), fn())).hooks.emit('x', {});
    assert.deepEqual(delays, [1000, 10000, 60000]);
    // Certificate errors are final.
    assert.equal(retryable(Object.assign(new Error('expired'), { code: 'CERT_HAS_EXPIRED' }), 0), false);
    assert.equal(retryable(Object.assign(new Error('alt'), { code: 'ERR_TLS_CERT_ALTNAME_INVALID' }), 0), false);
    assert.equal(retryable(Object.assign(new Error('self'), { code: 'DEPTH_ZERO_SELF_SIGNED_CERT' }), 0), false);
    // A hook removed (or given another URL) before its retry gets no more tries.
    let sends = 0;
    const pending = [];
    const removed = run(cfg, (u, b, h, done) => (sends++, done(null, 500)), (fn) => pending.push(fn));
    removed.hooks.emit('x', {});
    cfg.value = { webhooks: [{ id: 'a', url: 'https://other.example.com/' }] };
    pending.shift()();
    assert.equal(sends, 1);
    assert.deepEqual([removed.hooks.status().queued, removed.hooks.status().failed], [0, 1]);
    assert.match(removed.errors[0], /EHOOKGONE/);
    // A sender that throws does not leave the delivery queued.
    const thrown = run({ value: { webhooks: [{ id: 'a', url: 'https://a.example.com/' }] } }, () => {
        throw Object.assign(new Error('boom'), { code: 'EBLOCKED' });
    }, () => {});
    assert.doesNotThrow(() => thrown.hooks.emit('x', {}));
    assert.equal(thrown.hooks.status().queued, 0);
    // A receiver that sends headers and trickles the body hits the total deadline.
    const server = http.createServer((req, res) => {
        req.resume();
        res.writeHead(200);
        const iv = setInterval(() => res.write('.'), 50);
        res.on('close', () => clearInterval(iv));
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    try {
        const send = localSend(server.address().port, { timeoutMs: 300 });
        const started = Date.now();
        const err = await new Promise((resolve) => send('https://t.example.com/', '{}', {}, (e) => resolve(e)));
        assert.equal(err && err.code, 'ETIMEDOUT');
        assert.ok(Date.now() - started < 3000);
    } finally {
        server.closeAllConnections();
        await new Promise((r) => server.close(r));
    }
});
