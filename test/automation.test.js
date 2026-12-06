'use strict';

// Automation surface: scoped API tokens, outbound webhooks, the SDK,
// config as code (API and CLI) and trusted plugins.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { createTokenStore, scopeFor } = require('../src/admin/tokens');
const { createWebhooks } = require('../src/integrations/webhooks');
const { DasiiClient, DasiiError } = require('../sdk/dasiiproxy');
const { startApp, startUpstream, request, cfHeaders, admin, makeDataDir } = require('./helpers');

const quiet = { info() {}, warn() {}, error() {} };
const bearer = (ctx, token, method, p, body) => request(ctx.ports.dashboard, { method, path: p, headers: { authorization: `Bearer ${token}` }, body });

test('safe lookup: internal addresses are refused for outbound webhooks', () => {
    const { isPublicAddress } = require('../src/util/safe-lookup');
    for (const a of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1']) assert.equal(isPublicAddress(a), false, a);
    for (const a of ['::ffff:7f00:1', '::127.0.0.1', '2002:7f00:1::', '2001:0:7f00:1::', '[::1]']) assert.equal(isPublicAddress(a), false, a);
    for (const a of ['93.184.216.34', '2606:4700::6810:84e5', '8.8.8.8']) assert.equal(isPublicAddress(a), true, a);
    const { urlAllowed } = require('../src/util/safe-lookup');
    assert.equal(urlAllowed('https://127.0.0.1/x'), false);
    assert.equal(urlAllowed('https://[::1]/x'), false);
    assert.equal(urlAllowed('https://169.254.169.254/latest'), false);
    assert.equal(urlAllowed('https://hooks.example.com/x'), true);
});

test('scopeFor: reads, writes by area, admin fallback, never-by-token endpoints', () => {
    assert.equal(scopeFor('GET /api/bans'), 'read');
    assert.equal(scopeFor('POST /api/bans/add'), 'bans:write');
    assert.equal(scopeFor('POST /api/v1/routes/upstreams'), 'routes:write');
    assert.equal(scopeFor('POST /api/v1/rules/update'), 'rules:write');
    assert.equal(scopeFor('POST /api/v1/config/apply'), 'config:write');
    assert.equal(scopeFor('POST /api/v1/certs'), 'admin');
    assert.equal(scopeFor('POST /api/password'), null);
    assert.equal(scopeFor('POST /api/v1/tokens'), null);
    assert.equal(scopeFor('GET /api/v1/tokens'), null);
});

test('token store: hashed at rest, expiry, revoke, input checks', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dasii-tok-'));
    try {
        let t = 1000;
        const store = createTokenStore({ file: path.join(dir, 'api-tokens.json'), log: quiet, now: () => t });
        const { token, record } = store.create({ name: 'ci', scopes: ['read'], expiresDays: 1 });
        assert.match(token, /^dsp_[a-f0-9]{12}_[A-Za-z0-9_-]{43}$/);
        assert.equal(store.verify(`Bearer ${token}`).id, record.id);
        assert.equal(store.verify(`Bearer ${token.slice(0, -1)}x`), null);
        assert.equal(store.verify('Basic abc'), null);
        t += 2 * 86400000;
        assert.equal(store.verify(`Bearer ${token}`), null); // expired
        assert.throws(() => store.create({ name: '', scopes: ['read'] }), /tokens.name/);
        assert.throws(() => store.create({ name: 'x', scopes: ['root'] }), /tokens.scopes/);
        assert.equal(store.revoke(record.id), true);
        assert.equal(store.revoke(record.id), false);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('API tokens: scopes enforced, no CSRF needed, secrets need admin, tokens cannot manage tokens, audit names the token', async () => {
    const ctx = await startApp({ appOptions: { healthChecks: false, webhookSend: (u, b, h, done) => done(null, 200) } });
    try {
        const created = await admin(ctx, 'POST', '/api/v1/tokens', { name: 'ci', scopes: ['read', 'bans:write', 'config:write'] });
        assert.equal(created.status, 200, created.text);
        const tok = created.json.token;
        assert.equal((await admin(ctx, 'GET', '/api/v1/tokens')).json.tokens[0].name, 'ci');
        // The whole secret part: it is base64url and may contain "_", so split('_') could
        // yield an empty or short fragment that matches anything.
        const secret = /^dsp_[a-f0-9]{12}_([A-Za-z0-9_-]{43})$/.exec(tok)[1];
        assert.equal(JSON.stringify((await admin(ctx, 'GET', '/api/v1/tokens')).json).includes(secret), false);
        assert.equal((await bearer(ctx, tok, 'GET', '/api/bans')).status, 200);
        const ban = await bearer(ctx, tok, 'POST', '/api/bans/add', { target: '203.0.113.50', reason: 'api' });
        assert.equal(ban.status, 200, ban.text);
        assert.equal((await bearer(ctx, tok, 'POST', '/api/v1/cache/purge', {})).status, 403); // no cache:write
        assert.equal((await bearer(ctx, tok, 'POST', '/api/password', { current: 'x', next: 'y' })).status, 403);
        assert.equal((await bearer(ctx, tok, 'GET', '/api/v1/tokens')).status, 403);
        assert.equal((await bearer(ctx, tok, 'POST', '/api/config', { cfApiToken: 'stolen' })).status, 403);
        assert.equal((await bearer(ctx, tok, 'POST', '/api/config', { enableAccessLogs: true })).status, 200);
        assert.equal((await bearer(ctx, 'dsp_000000000000_' + 'a'.repeat(43), 'GET', '/api/bans')).status, 401);
        // Sensitive settings need admin; webhook URLs are redacted for non-admin tokens.
        assert.equal((await bearer(ctx, tok, 'POST', '/api/config', { webhooks: [{ id: 'x', url: 'https://evil.example.com/' }] })).status, 403);
        assert.equal((await bearer(ctx, tok, 'POST', '/api/config', { ipWhitelist: ['0.0.0.0/0'] })).status, 403);
        // Where Cloudflare points the sites: the next DNS sync would write these
        // into every route's records, so config:write alone must not change them.
        for (const part of [{ serverPublicIp: '203.0.113.66' }, { serverPublicIpv6: '2001:db8::66' }, { cfZoneId: 'b'.repeat(32) }, { enableCloudflare: true }]) {
            assert.equal((await bearer(ctx, tok, 'POST', '/api/config', part)).status, 403, JSON.stringify(part));
            const doc = { dasiiproxy: 'config', version: 1, settings: part };
            assert.equal((await bearer(ctx, tok, 'POST', '/api/v1/config/apply', { doc, dryRun: true })).status, 403, JSON.stringify(part));
        }
        assert.notEqual((await admin(ctx, 'GET', '/api/config')).json.serverPublicIp, '203.0.113.66');
        await admin(ctx, 'POST', '/api/config', { webhooks: [{ id: 'siem', url: 'https://siem.example.com/hooks/SECRETPATH' }] });
        const seen = JSON.stringify((await bearer(ctx, tok, 'GET', '/api/config')).json) + JSON.stringify((await bearer(ctx, tok, 'GET', '/api/v1/config/export')).json) + JSON.stringify((await bearer(ctx, tok, 'GET', '/api/v1/webhooks')).json);
        assert.equal(seen.includes('SECRETPATH'), false);
        assert.ok(seen.includes('https://siem.example.com'));
        // Config apply with routes needs routes:write as well.
        const doc = (await bearer(ctx, tok, 'GET', '/api/v1/config/export')).json;
        assert.equal((await bearer(ctx, tok, 'POST', '/api/v1/config/apply', { doc: { dasiiproxy: 'config', version: 1, vhosts: {} }, dryRun: true })).status, 403);
        assert.equal((await bearer(ctx, tok, 'POST', '/api/v1/config/apply', { doc: { dasiiproxy: 'config', version: 1, settings: { enableAccessLogs: false } }, dryRun: true })).status, 200);
        void doc;
        const audit = (await admin(ctx, 'GET', '/api/audit')).json;
        assert.ok(JSON.stringify(audit).includes(created.json.record.id));
        assert.equal((await admin(ctx, 'POST', '/api/v1/tokens/revoke', { id: created.json.record.id })).status, 200);
        assert.equal((await bearer(ctx, tok, 'GET', '/api/bans')).status, 401);
    } finally {
        await ctx.close();
    }
});

test('outbound webhooks: matching events, HMAC signature, retries, give up after the last try', async () => {
    const calls = [];
    const timers = [];
    let fail = 2;
    const config = { notifyWebhookSecret: 'shared-secret-123456', webhooks: [{ id: 'a', url: 'https://a.example.com/h', events: ['ban.*'] }, { id: 'b', url: 'https://b.example.com/h', events: ['vhost.added'] }] };
    const hooks = createWebhooks({
        getConfig: () => config,
        log: quiet,
        random: () => 0.5, // no jitter
        setTimer: (fn, ms) => timers.push({ fn, ms }),
        send: (url, body, headers, done) => {
            calls.push({ url, body, headers });
            if (fail-- > 0) done(null, 500);
            else done(null, 204);
        },
    });
    assert.equal(hooks.emit('ban.created', { target: '1.2.3.4' }), 1);
    assert.equal(calls[0].url, 'https://a.example.com/h');
    const sig = crypto.createHmac('sha256', 'shared-secret-123456').update(`${calls[0].headers['X-Dasii-Timestamp']}.${calls[0].body}`).digest('hex');
    assert.equal(calls[0].headers['X-Dasii-Signature'], `sha256=${sig}`);
    assert.equal(JSON.parse(calls[0].body).data.target, '1.2.3.4');
    assert.deepEqual(timers.map((t) => t.ms), [1000]);
    timers.shift().fn();
    assert.equal(timers[0].ms, 10000);
    timers.shift().fn(); // third try succeeds
    assert.equal(hooks.status().delivered, 1);
    assert.equal(hooks.status().recent[0].tries, 3);
    assert.equal(hooks.emit('rule.created', {}), 0);
    fail = 10;
    hooks.emit('vhost.added', { domain: 'x.test' });
    while (timers.length) timers.shift().fn();
    assert.equal(hooks.status().failed, 1);
    assert.equal(hooks.status().queued, 0);
});

test('webhooks from the app: dashboard changes and automatic bans', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const sent = [];
    const ctx = await startApp({
        config: { honeypotBanMinutes: 30, webhooks: [{ id: 'siem', url: 'https://siem.example.com/x' }] },
        vhosts: { 'a.test': String(up.port) },
        appOptions: { healthChecks: false, webhookSend: (url, body, headers, done) => (sent.push(JSON.parse(body)), done(null, 200)) },
    });
    try {
        await request(ctx.ports.proxy, { path: '/wp-login.php', headers: cfHeaders('a.test') });
        assert.deepEqual(sent.map((s) => [s.event, s.data.source]), [['ban.created', 'honeypot']]);
        await admin(ctx, 'POST', '/api/vhosts/add', { domain: 'b.test', port: '3001' });
        await admin(ctx, 'POST', '/api/bans/add', { target: '203.0.113.60' });
        assert.deepEqual(sent.map((s) => s.event).filter((e) => e !== 'auth.login'), ['ban.created', 'vhost.added', 'ban.created']);
        assert.equal((await admin(ctx, 'GET', '/api/v1/webhooks')).json.delivered, sent.length);
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('SDK: bans, routes, config export and typed errors against a live server', async () => {
    const ctx = await startApp({ appOptions: { healthChecks: false } });
    try {
        const { token } = (await admin(ctx, 'POST', '/api/v1/tokens', { name: 'sdk', scopes: ['read', 'bans:write', 'routes:write'] })).json;
        const api = new DasiiClient({ baseUrl: `http://127.0.0.1:${ctx.ports.dashboard}`, token });
        await api.bans.add('203.0.113.70', { minutes: 5, reason: 'sdk' });
        assert.ok((await api.bans.list()).some((b) => b.target === '203.0.113.70'));
        await api.routes.add('sdk.test', 3005);
        assert.ok('sdk.test' in (await api.routes.list()));
        assert.equal((await api.config.export()).dasiiproxy, 'config');
        const err = await api.cache.purge().catch((e) => e);
        assert.ok(err instanceof DasiiError);
        assert.equal(err.status, 403);
        assert.equal(err.code, 'tokens.scope');
        assert.throws(() => new DasiiClient({ baseUrl: 'http://x' }), /token/);
    } finally {
        await ctx.close();
    }
});

test('config as code over the API: export, validate with paths, dry-run diff, apply with backup', async () => {
    const ctx = await startApp({ vhosts: { 'a.test': '3000', 'old.test': '3001' }, appOptions: { healthChecks: false } });
    try {
        const doc = (await admin(ctx, 'GET', '/api/v1/config/export')).json;
        assert.equal(doc.version, 1);
        assert.equal(doc.settings.dashboardPasswordHash, undefined);
        assert.equal(doc.settings.cfApiToken, undefined);
        const bad = { ...doc, settings: { rateLimit: { limit: 0 }, cfApiToken: 'x' }, vhosts: { 'bad host': '1' } };
        const v = (await admin(ctx, 'POST', '/api/v1/config/validate', { doc: bad })).json;
        assert.equal(v.ok, false);
        assert.deepEqual(v.errors.map((e) => e.code).sort(), ['ascode.domain', 'ascode.invalid', 'ascode.secret']);
        const next = { ...doc, settings: { enableAccessLogs: true }, vhosts: { 'a.test': '3000', 'new.test': { port: 3002, priority: 'low' } }, rules: { rules: [{ id: 'block-env', name: 'env', mode: 'enforce', when: { all: [{ field: 'path', op: 'eq', value: '/.env' }] }, action: { type: 'block' } }], builtinPriority: {} } };
        const dry = (await admin(ctx, 'POST', '/api/v1/config/apply', { doc: next, dryRun: true })).json;
        assert.deepEqual(dry.changes.map((c) => `${c.section}:${c.key}:${c.change}`).sort(), ['rules:block-env:added', 'settings:enableAccessLogs:changed', 'vhosts:new.test:added', 'vhosts:old.test:removed']);
        assert.equal('new.test' in (await admin(ctx, 'GET', '/api/v1/routes')).json, false);
        const applied = await admin(ctx, 'POST', '/api/v1/config/apply', { doc: next });
        assert.equal(applied.status, 200, applied.text);
        assert.ok(fs.existsSync(path.join(ctx.dataDir, 'backups', applied.json.backup, 'vhosts.json')));
        const routes = Object.keys((await admin(ctx, 'GET', '/api/v1/routes')).json).sort();
        assert.deepEqual(routes, ['a.test', 'new.test']);
        assert.equal((await admin(ctx, 'GET', '/api/v1/rules')).json.rules.some((r) => r.id === 'block-env'), true);
        const refused = await admin(ctx, 'POST', '/api/v1/config/apply', { doc: bad });
        assert.equal(refused.status, 400);
        assert.ok(Array.isArray(refused.json.details));
    } finally {
        await ctx.close();
    }
});

test('config as code on the CLI: export, validate, diff, apply', () => {
    const dir = makeDataDir({ vhosts: { 'a.test': '3000' } });
    const cli = path.join(__dirname, '..', 'bin', 'dasiiproxy.js');
    const run = (args) => spawnSync(process.execPath, [cli, ...args], { env: { ...process.env, DASIIPROXY_DATA_DIR: dir }, encoding: 'utf8' });
    try {
        const file = path.join(dir, 'site.json');
        assert.equal(run(['config', 'export', '--out', file]).status, 0);
        const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
        assert.equal(run(['config', 'validate', file]).status, 0);
        doc.vhosts['b.test'] = '3001';
        fs.writeFileSync(file, JSON.stringify(doc));
        const diff = run(['config', 'diff', file]);
        assert.equal(diff.status, 0);
        assert.match(diff.stdout, /vhosts · b\.test/);
        assert.equal(run(['config', 'apply', file, '--dry-run']).status, 0);
        assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'vhosts.json'), 'utf8'))['b.test'], undefined);
        assert.equal(run(['config', 'apply', file]).status, 0);
        assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'vhosts.json'), 'utf8'))['b.test'], '3001');
        doc.settings = { rateLimit: { limit: -1 } };
        fs.writeFileSync(file, JSON.stringify(doc));
        const bad = run(['config', 'validate', file]);
        assert.equal(bad.status, 1);
        assert.match(bad.stdout, /settings\.rateLimit/);
        assert.equal(run(['config', 'validate', path.join(dir, 'missing.json')]).status, 1);
        assert.equal(run(['config', 'frobnicate']).status, 1);
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('plugins: request hooks block, broken hooks switch off, events arrive, bad names and missing files are reported', async () => {
    const up = await startUpstream((req, res) => res.end('ok'));
    const files = {
        'plugins/no-admin.js': "module.exports = { version: '1.0.0', setup(api) { api.onRequest((r) => (r.path.startsWith('/admin') ? { action: 'block', status: 451, reason: 'nope' } : null)); api.onEvent((e, d) => { if (e === 'ban.created') require('fs').writeFileSync(require('path').join(__dirname, 'seen.txt'), d.target); }); } };",
        'plugins/broken.js': "module.exports = { setup(api) { api.onRequest(() => { throw new Error('boom'); }); } };",
        'plugins/nosetup.js': 'module.exports = {};',
    };
    const ctx = await startApp({ config: { plugins: { enabled: true, list: ['no-admin', 'broken', 'nosetup', 'missing'] } }, files, vhosts: { 'a.test': String(up.port) }, appOptions: { healthChecks: false } });
    try {
        assert.equal((await request(ctx.ports.proxy, { path: '/admin/x', headers: cfHeaders('a.test') })).status, 451);
        for (let i = 0; i < 3; i++) assert.equal((await request(ctx.ports.proxy, { path: '/', headers: cfHeaders('a.test') })).status, 200);
        await admin(ctx, 'POST', '/api/bans/add', { target: '203.0.113.80' });
        assert.equal(fs.readFileSync(path.join(ctx.dataDir, 'plugins', 'seen.txt'), 'utf8'), '203.0.113.80');
        const st = (await admin(ctx, 'GET', '/api/v1/plugins')).json;
        const by = Object.fromEntries(st.plugins.map((p) => [p.name, p]));
        assert.equal(by['no-admin'].loaded, true);
        assert.equal(by['no-admin'].version, '1.0.0');
        assert.equal(by.broken.errors >= 3, true);
        assert.equal(by.nosetup.error, 'plugins.noSetup');
        assert.equal(by.missing.error, 'plugins.missing');
    } finally {
        await ctx.close();
        await up.close();
    }
});

test('dashboard: tokens, config export and automation panels; strings exist', () => {
    const js = fs.readFileSync(path.join(__dirname, '..', 'public', 'dashboard.js'), 'utf8');
    const dict = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'locales', 'tr.json'), 'utf8'));
    for (const s of ['function tokensBox(', 'function ascodeBox(', 'function automationBox(', "'/api/v1/tokens/revoke'", "'/api/v1/config/export'"]) assert.ok(js.includes(s), s);
    for (const sc of require('../src/admin/tokens').SCOPES) assert.equal(typeof dict.ui.tokens.scopes[sc.replace(':', '_')], 'string', sc);
    for (const k of ['title', 'hint', 'create', 'createdBody']) assert.equal(typeof dict.ui.tokens[k], 'string', k);
    for (const k of ['missing', 'name', 'noSetup', 'setup']) assert.equal(typeof dict.ui.automation.pluginErrors[k], 'string', k);
});
